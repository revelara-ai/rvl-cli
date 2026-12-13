//! The verdict line over call sites no spec covers.
//!
//! A call site that abstains for want of a spec was never checked, so the
//! footer must not say "commit clean" over it. Without an API key the scan
//! also says on stderr, once, what it did not load and how to load it. The
//! exit code is the same either way: this changes what the scan says, not
//! what it blocks.
//!
//! The repository, its file and the client library `ledgerwire` that no
//! spec describes are invented; the resolved case calls the standard
//! library's queue, which a synthetic spec fixture in this repository covers.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Mirrors `TEST_KEYSET_ENV` in `crates/rvl/src/keyset.rs`.
const TEST_KEYSET_ENV: &str = "RVL_TEST_KEYSET_HEX";

/// The note a keyless scan prints, cut to the part a test can pin.
const NO_KEY_NOTE: &str = "no API key: the commercial spec tier and its judgments were not loaded";

fn manifest_dir() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into())
        .into()
}

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_rvl"));
    for k in [
        "RVL_BASE_REF",
        "GITHUB_BASE_REF",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME",
        "RVL_API_KEY",
        "RVL_CONTEXT",
    ] {
        c.env_remove(k);
    }
    c.env("RVL_OFFLINE", "1");
    c
}

/// A scan root under a name we choose (a random temp name containing "test"
/// would class the file as test support), holding one Python file whose one
/// call is `line`, and the packet stream a helper would emit for it.
fn write_fixture(tag: &str, client_type: &str, func: &str, line: &str) -> (PathBuf, PathBuf) {
    let root = std::env::temp_dir().join(format!("rvl-keyless-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let src = root.join("billing");
    std::fs::create_dir_all(&src).unwrap();
    let file = src.join("ledger_sync.py");
    std::fs::write(&file, format!("def pull(url):\n    return {line}\n")).unwrap();
    let packet = serde_json::json!({
        "snapshot_id": "fixture",
        "file_path": file.to_str().unwrap(),
        "line_number": 2,
        "func": func,
        "client_type": client_type,
        "snippet": format!("return {line}"),
        "lang": "python",
    });
    let packets = root.join("retrieved.jsonl");
    std::fs::write(&packets, format!("{packet}\n")).unwrap();
    let home = root.join("home");
    std::fs::create_dir_all(home.join(".revelara")).unwrap();
    // A config file with no key, so the scan finds none anywhere.
    std::fs::write(
        home.join(".revelara/config.yaml"),
        "api_url: http://127.0.0.1:9\n",
    )
    .unwrap();
    (root, packets)
}

/// Install a signed open tier with no API specs, as a fresh keyless sync
/// leaves it. Returns the verifying key, hex encoded.
fn install_open_tier(cache: &Path) -> String {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let signing = ed25519_dalek::SigningKey::from_bytes(&rand::random());
    let key_hex = hex::encode(signing.verifying_key().to_bytes());
    let keyset = rvl_cache::Keyset::from_hex(&[key_hex.as_str()]).unwrap();
    let bytes = format!(
        r#"{{"schema":1,"content_version":"{}.oss","specs":{{"apis":[],"configs":[]}}}}"#,
        rvl_cache::today_utc()
    )
    .into_bytes();
    let sig = base64::engine::general_purpose::STANDARD.encode(signing.sign(&bytes).to_bytes());
    let store = rvl_cache::CacheStore::open(&cache.join("oss")).unwrap();
    let outcome = store.install(&bytes, &sig, &keyset);
    assert!(
        matches!(outcome, rvl_cache::SyncOutcome::Installed { .. }),
        "the test envelope must install: {outcome:?}"
    );
    key_hex
}

fn text(out: &Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// The repro: one call no spec covers, no API key, only the open tier
/// installed. The scan says what it did not load, once, and the footer names
/// the unchecked site instead of "commit clean". `--strict` exits the same.
#[cfg(debug_assertions)]
#[test]
fn a_keyless_scan_with_an_unspecced_call_names_it_and_is_not_clean() {
    let (root, packets) = write_fixture("no-spec", "ledgerwire", "fetch", "ledgerwire.fetch(url)");
    let cache = root.join("cache");
    let key_hex = install_open_tier(&cache);
    for strict in [false, true] {
        let mut c = bin();
        c.args(["scan", "--retrieved"]).arg(&packets);
        if strict {
            c.arg("--strict");
        }
        let out = c
            .current_dir(&root)
            .env("RVL_CACHE_DIR", &cache)
            .env("HOME", root.join("home"))
            .env(TEST_KEYSET_ENV, &key_hex)
            .output()
            .expect("failed to run rvl");
        let (stdout, stderr) = text(&out);
        assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
        assert!(stdout.contains("0/1 API surfaces resolved"), "{stdout}");
        assert_eq!(
            stderr.matches(NO_KEY_NOTE).count(),
            1,
            "the note is said once per scan: {stderr}"
        );
        assert!(
            stderr.contains("rvl login") && stderr.contains("RVL_API_KEY"),
            "the note says how to load the tier: {stderr}"
        );
        assert!(!stdout.contains("commit clean"), "{stdout}");
        assert!(
            stdout.contains("1 API call site not checked (no spec); an API key loads more specs"),
            "{stdout}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

/// Every site resolves: the footer keeps its wording and the exit code is
/// unchanged. The spec is a synthetic fixture already in the repository,
/// loaded by path; the call passes the bound that spec asks for.
#[test]
fn a_scan_where_every_site_resolves_keeps_the_clean_footer() {
    let (root, packets) = write_fixture(
        "all-resolved",
        "queue.Queue",
        "put",
        "jobs.put(url, timeout=5)",
    );
    let specs = manifest_dir().join("tests/fixtures/queue_capacity_specs.json");
    let out = bin()
        .args(["scan", "--retrieved"])
        .arg(&packets)
        .arg("--specs-file")
        .arg(&specs)
        .current_dir(&root)
        .env("RVL_CACHE_DIR", root.join("cache"))
        .env("HOME", root.join("home"))
        .output()
        .expect("failed to run rvl");
    let (stdout, stderr) = text(&out);
    assert_eq!(out.status.code(), Some(0), "{stdout}\n{stderr}");
    assert!(stdout.contains("1/1 API surfaces resolved"), "{stdout}");
    assert!(stdout.contains("commit clean"), "{stdout}");
    assert!(!stdout.contains("not checked"), "{stdout}");
    let _ = std::fs::remove_dir_all(&root);
}
