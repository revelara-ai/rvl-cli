//! `rvl doctor [--fix]` — diagnose (and where it is safe, repair) this
//! machine's ability to scan THIS repository.
//!
//! an earlier change removed most first-run friction: the scripted retrievers ride
//! inside the binary, cindex/rustindex/goindex ride the release archive, and a
//! hand-built helper is found at the canonical dir with no env var. Two manual
//! steps survive BY DESIGN, and both are exactly what a doctor should own:
//!
//!   * csindex needs a .NET 8 SDK and one `dotnet build` — we deliberately do
//!     not bundle ~9 MB of Roslyn for every target.
//!   * tsindex needs a COMPATIBLE `typescript`. npm's `typescript` now
//!     resolves to 7.x, the native port with no `ts.sys` and no
//!     `createProgram`, which crashes mid-run. The pin is `^5.9.3` and the pin
//!     is load-bearing, not incidental.
//!
//! Two properties this file exists to keep:
//!
//! REPO-AWARE. The languages reported are the ones [`detect_languages`]
//! finds — the SAME function the scan uses, not a second detector that would
//! drift. A Go shop is never told about .NET.
//!
//! THE SAME HONESTY DISCIPLINE AS THE SCAN ROLL-CALL. Per lane it names which
//! helper resolved and FROM WHICH SLOT (`env:` / `bundled` / `embedded` /
//! `installed` / `PATH`), plus whether the runtime that helper drives exists.
//! A stale helper shadowing the shipped one via PATH is undiagnosable from any
//! other output this binary produces, and it is diagnosable here.
//!
//! `--fix` performs only repairs that are safe, idempotent, and local:
//! extracting the embedded helpers, npm-installing the PINNED typescript into
//! the helper dir, building csindex when a .NET SDK and the project source are
//! both already present, and refreshing the spec cache when credentials are
//! already configured. Anything needing a system package manager or sudo is
//! PRINTED, never run. Every action is announced before it runs, and a second
//! `--fix` on a healthy machine performs none of them.

use crate::embedded_helpers;
use crate::hook;
use crate::hook::Status;
use crate::{
    detect_languages, detect_unsupported, embedded_for, find_on_path, helper_drift,
    language_is_incidental, missing_helper_hint, node_path_for, resolve_helper,
    test_material_only_languages, typescript_install_command, typescript_install_dir, Config,
    HelperKind, Lang,
};
use rvl_data::BIN;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

/// `doctor` found a gap this repository's scan would trip over.
///
/// Reuses the binary's existing contract rather than inventing a code: `1` is
/// already "the scan could not complete" (see the EXIT-CODE CONTRACT in
/// `main.rs`), and an unresolvable retriever for a language this repo contains
/// is precisely that condition, reported one step earlier. `2` stays the usage
/// error (an unknown `--format`), and `0` means everything THIS repo needs is
/// satisfied. WARN never changes the code: a warning is a thing worth knowing,
/// not a thing that stops a scan.
const EXIT_GAP: u8 = 1;

/// The `typescript` requirement tsindex enforces, read out of the helper this
/// binary CARRIES rather than restated here.
///
/// The pin lives in `helpers/tsindex/tsindex.js` as `const TS_REQUIREMENT`,
/// and a second copy in Rust would be a second thing to update: the day the
/// helper moves to `^6` and this file does not, `--fix` installs a compiler
/// the helper then rejects, which is worse than not fixing at all. Parsing it
/// out is three lines and cannot drift.
pub(crate) fn ts_requirement() -> String {
    parse_ts_requirement(embedded_helpers::TSINDEX.contents).unwrap_or_else(|| "^5.9.3".to_string())
}

fn parse_ts_requirement(src: &str) -> Option<String> {
    let rest = src.split("TS_REQUIREMENT").nth(1)?;
    let rest = rest.split_once('\'')?.1;
    let (req, _) = rest.split_once('\'')?;
    (!req.is_empty()).then(|| req.to_string())
}

/// One reported line, plus the command that would close it.
struct Check {
    section: &'static str,
    status: Status,
    label: String,
    detail: String,
    /// The exact command a reader should run. `None` when nothing is wrong or
    /// nothing can be done from here.
    remedy: Option<String>,
    /// Whether `--fix` is allowed to run [`Check::remedy`] itself. False for
    /// anything needing a package manager, sudo, or a decision.
    fixable: bool,
}

impl Check {
    fn new(section: &'static str, status: Status, label: impl Into<String>) -> Self {
        Check {
            section,
            status,
            label: label.into(),
            detail: String::new(),
            remedy: None,
            fixable: false,
        }
    }
    fn detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }
    fn remedy(mut self, r: impl Into<String>) -> Self {
        self.remedy = Some(r.into());
        self
    }
    fn fixable(mut self) -> Self {
        self.fixable = true;
        self
    }
}

pub struct DoctorArgs {
    pub path: Option<PathBuf>,
    pub fix: bool,
    pub format: Option<String>,
}

pub fn run(args: DoctorArgs) -> ExitCode {
    let json = match args.format.as_deref() {
        None | Some("text") => false,
        Some("json") => true,
        Some(other) => {
            eprintln!("error: unknown --format {other:?} (expected text or json)");
            return ExitCode::from(2);
        }
    };
    let root = args.path.unwrap_or_else(|| PathBuf::from("."));

    // --fix runs FIRST and announces itself, so the report that follows
    // describes the machine as it now is rather than as it was. A doctor that
    // printed a gap it had just closed would teach the reader to distrust it.
    if args.fix {
        if json {
            eprintln!("note: --fix narrates its actions on stderr; stdout stays JSON");
        }
        apply_fixes(&root);
        eprintln!();
    }

    let checks = collect(&root);
    let worst = checks
        .iter()
        .map(|c| c.status)
        .max()
        .unwrap_or(Status::Pass);
    if json {
        print!("{}", render_json(&root, &checks, worst));
    } else {
        print!("{}", render_text(&root, &checks, worst, args.fix));
    }
    if worst == Status::Fail {
        ExitCode::from(EXIT_GAP)
    } else {
        ExitCode::SUCCESS
    }
}

// --- the checks ---

fn collect(root: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    let langs = detect_languages(root);
    out.extend(repo_checks(root, &langs));
    out.extend(retriever_checks(root, &langs));
    out.extend(config_checks());
    out.extend(spec_cache_checks());
    out.extend(hook_checks(root));
    out
}

fn repo_checks(root: &Path, langs: &[Lang]) -> Vec<Check> {
    let mut out = Vec::new();
    if langs.is_empty() {
        // Not an error, and the scan agrees: a pure-infrastructure repo has no
        // source any retriever reads, and the config/secret/structure lanes
        // read the tree directly.
        out.push(Check::new("repo", Status::Pass, "languages").detail(
            "none detected; the config, secret and structure lanes read the tree directly",
        ));
    } else {
        let names: Vec<String> = langs.iter().map(|l| l.to_string()).collect();
        out.push(Check::new("repo", Status::Pass, "languages").detail(names.join(", ")));
    }
    let unsupported = detect_unsupported(root);
    if !unsupported.is_empty() {
        // Reported, and deliberately only a WARN with no remedy: nothing the
        // reader can install makes these readable today. Staying silent about
        // them is the failure mode — silence is
        // indistinguishable from "scanned and clean".
        let list: Vec<String> = unsupported
            .iter()
            .map(|(n, c)| format!("{n} ({c} files)"))
            .collect();
        out.push(
            Check::new("repo", Status::Warn, "no retriever exists").detail(format!(
                "{} — these lanes cannot be read by any version of {BIN} yet",
                list.join(", ")
            )),
        );
    }
    out
}

/// The interpreter a resolved helper is driven by, when it needs one. `None`
/// means "not driven by an interpreter", NOT "needs nothing at runtime": the
/// native helpers have runtime prerequisites of their own, probed by
/// [`native_lane_checks`].
fn runtime_for(kind: HelperKind) -> Option<&'static str> {
    match kind {
        HelperKind::Executable => None,
        HelperKind::PyScript => Some("python3"),
        HelperKind::NodeScript => Some("node"),
        HelperKind::DotnetAssembly => Some("dotnet"),
        HelperKind::JavaSource => Some("java"),
    }
}

/// Probe what the scan will ACTUALLY need to run a native helper's lane.
///
/// "The helper is a native binary we shipped" is not "the helper can run":
/// goindex shells the `go` tool, cindex dlopens libclang at process start
/// (clang-sys with the `runtime` feature — `ldd` shows libclang is NOT
/// linked), and rustindex drives rust-analyzer over a loadable cargo
/// workspace. doctor used to answer "native — no runtime prereq" for all
/// three before checking anything, so a missing toolchain read PASS here
/// while the scan's own lane failed — an honest scan verdict under a
/// dishonest doctor verdict, which sends the reader to their code or config
/// for a problem that is one missing install. Gaps are reported exactly like
/// the interpreted lanes: the named gap plus the command that closes it.
fn native_lane_checks(
    lang: Lang,
    helper: &crate::ResolvedHelper,
    gap: Status,
    label: String,
    where_from: &str,
) -> Vec<Check> {
    match lang {
        // goindex shells the `go` tool for its package-graph load; without it
        // the helper exits 2 and the lane fails.
        Lang::Go => match find_on_path("go") {
            Some(p) => vec![Check::new("retrievers", Status::Pass, label)
                .detail(format!("{where_from}, drives `go` at {}", p.display()))],
            None => vec![Check::new("retrievers", gap, label)
                .detail(format!(
                    "{where_from}, but `go` is not installed, so this lane cannot run"
                ))
                .remedy(format!(
                    "install go with your system package manager, then re-run `{BIN} doctor`"
                ))],
        },
        // Probed by CAPABILITY through the helper's own `--engine-check`,
        // which prints the loaded clang version or fails with the same
        // message (and the same discovery) the scan itself would — a second
        // libclang discovery here could only drift from the real one.
        Lang::CCpp => {
            let probe = Command::new(&helper.path).arg("--engine-check").output();
            vec![match probe {
                Ok(o) if o.status.success() => {
                    let version = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    Check::new("retrievers", Status::Pass, label)
                        .detail(format!("{where_from}, libclang loads ({version})"))
                }
                Ok(o) => {
                    let why = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    let why = if why.is_empty() {
                        format!("`--engine-check` exited {}", o.status)
                    } else {
                        why
                    };
                    Check::new("retrievers", gap, label)
                        .detail(format!("{where_from}, but {why}"))
                        .remedy(
                            "install libclang (e.g. `apt install libclang-dev`), or point \
                             LIBCLANG_PATH at one",
                        )
                }
                Err(e) => Check::new("retrievers", gap, label).detail(format!(
                    "{where_from}, but it could not be run to probe libclang: {e}"
                )),
            }]
        }
        // rustindex needs rust-analyzer (RVL_RUST_ANALYZER override, else
        // PATH — the same discovery order ra::discover uses) AND a loadable
        // cargo workspace. The workspace half is probed by the PRESENCE of
        // `cargo` only: `cargo metadata` is a full workspace load (it can
        // resolve dependencies and write the lockfile), which is far too
        // expensive and side-effectful for a doctor that may run per repo.
        Lang::Rust => {
            let mut out = Vec::new();
            let ra_env = std::env::var_os(rustindex::ra::ENV_RA_PATH)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            out.push(match ra_env {
                Some(p) if p.is_file() => {
                    Check::new("retrievers", Status::Pass, label).detail(format!(
                        "{where_from}, rust-analyzer at {} ({})",
                        p.display(),
                        rustindex::ra::ENV_RA_PATH
                    ))
                }
                Some(p) => Check::new("retrievers", gap, label)
                    .detail(format!(
                        "{where_from}, but {} points at {} which does not exist",
                        rustindex::ra::ENV_RA_PATH,
                        p.display()
                    ))
                    .remedy(format!(
                        "point {} at a rust-analyzer binary, or unset it and \
                         `rustup component add rust-analyzer`",
                        rustindex::ra::ENV_RA_PATH
                    )),
                None => match find_on_path("rust-analyzer") {
                    Some(p) => Check::new("retrievers", Status::Pass, label)
                        .detail(format!("{where_from}, rust-analyzer at {}", p.display())),
                    // The scan error's own wording: "no rust-analyzer found:
                    // set RVL_RUST_ANALYZER to the binary, or install the
                    // rustup component".
                    None => Check::new("retrievers", gap, label)
                        .detail(format!(
                            "{where_from}, but no rust-analyzer was found, so this lane \
                             cannot run"
                        ))
                        .remedy(format!(
                            "rustup component add rust-analyzer (or set {} to the binary)",
                            rustindex::ra::ENV_RA_PATH
                        )),
                },
            });
            if find_on_path("cargo").is_none() {
                out.push(
                    Check::new("retrievers", gap, "Rust workspace (cargo)")
                        .detail(
                            "rustindex loads the workspace via `cargo metadata`, and `cargo` \
                             is not installed"
                                .to_string(),
                        )
                        .remedy("install rustup (https://rustup.rs), which provides cargo"),
                );
            }
            out
        }
        // A helper for a scripted language found as a native executable (a
        // user's own build on PATH): nothing further is known to probe.
        _ => {
            vec![Check::new("retrievers", Status::Pass, label)
                .detail(format!("{where_from}, native"))]
        }
    }
}

fn retriever_checks(root: &Path, langs: &[Lang]) -> Vec<Check> {
    let mut out = Vec::new();
    // The scan does not read a language found only in test material,
    // so no helper is needed for it and none is probed. It is
    // still named, with the count and the flag that reads it, because the
    // doctor and the scan must tell the same story about what goes unread.
    let skipped = test_material_only_languages(root, langs);
    for &lang in langs {
        let label = format!("{lang} ({})", lang.helper_base());
        if let Some((_, files)) = skipped.iter().find(|(l, _)| *l == lang) {
            out.push(
                Check::new("retrievers", Status::Pass, label).detail(format!(
                    "skipped by the scan: found only in test material ({files} file{}), so no \
                     helper is needed; `rvl scan --include-tests` reads it",
                    if *files == 1 { "" } else { "s" }
                )),
            );
            continue;
        }
        // A language present only as a fixture or testdata must not be
        // reported as a hard gap: the scan itself degrades that lane rather
        // than failing, so the doctor must agree or it would send
        // someone to install a .NET SDK for one vendored sample.
        let incidental = language_is_incidental(root, lang);
        let gap = if incidental {
            Status::Warn
        } else {
            Status::Fail
        };
        match resolve_helper(lang) {
            Err(e) => {
                // The resolver's error ENDS in the install hint, and the hint
                // is about to be printed on its own `fix:` line. Printing it
                // twice in one row is how a reader learns to skim past the
                // line that mattered, so it is stripped from the detail and
                // whatever else the error said (an extraction failure, say)
                // is kept.
                let hint = missing_helper_hint(lang);
                let why = format!("{e:#}")
                    .replace(&hint, "")
                    .trim_end_matches([':', ' '])
                    .to_string();
                let mut c = Check::new("retrievers", gap, label)
                    .detail(if incidental {
                        format!("{why}; this repo carries {lang} only as non-production material, so the scan degrades this lane instead of failing")
                    } else {
                        why
                    })
                    .remedy(hint);
                if lang == Lang::CSharp && find_on_path("dotnet").is_some() {
                    if let Some(proj) = csindex_project_dir() {
                        c = c.remedy(csindex_build_command(&proj)).fixable();
                    }
                }
                out.push(c);
            }
            Ok(h) => {
                // THE SLOT IS THE POINT. "goindex resolved" is not a useful
                // sentence; "goindex resolved from PATH when a bundled one
                // exists" is the whole diagnosis.
                // And when that file is not the build this binary ships, the
                // same slot says so.
                let drift = helper_drift(lang, &h)
                    .map(|d| format!("; helper drift: {d}"))
                    .unwrap_or_default();
                let where_from = format!("{} ({}){drift}", h.path.display(), h.source);
                match runtime_for(h.kind) {
                    // Native: no interpreter, but NOT "no runtime prereq" —
                    // probe what the scan will actually need.
                    None => out.extend(native_lane_checks(lang, &h, gap, label, &where_from)),
                    Some(rt) if find_on_path(rt).is_none() => out.push(
                        Check::new("retrievers", gap, label)
                            .detail(format!(
                                "{where_from}, but `{rt}` is not installed, so this lane cannot run"
                            ))
                            .remedy(format!(
                                "install {rt} with your system package manager, then re-run `{BIN} doctor`"
                            )),
                    ),
                    Some(rt) => {
                        out.push(
                            Check::new("retrievers", Status::Pass, label)
                                .detail(format!("{where_from}, runs under `{rt}`")),
                        );
                        if lang == Lang::TypeScript {
                            out.push(typescript_compiler_check(root, gap));
                        }
                    }
                }
            }
        }
    }
    out
}

/// tsindex drives the real TypeScript compiler API, so `node` being present is
/// only half the prerequisite. Probed by CAPABILITY, exactly as the helper
/// itself probes it: npm's `typescript` now resolves to the 7.x native port,
/// which has neither `ts.sys` nor `createProgram` and whose version string
/// gives no reliable signal.
fn typescript_compiler_check(root: &Path, gap: Status) -> Check {
    let label = "TypeScript compiler (typescript)";
    let (Some(helper_dir), Some(install_dir)) =
        (embedded_helpers::cache_root(), typescript_install_dir())
    else {
        return Check::new("retrievers", Status::Warn, label)
            .detail("no writable helper dir, so the compiler could not be probed");
    };
    let req = ts_requirement();
    // Into the directory that survives an upgrade, which the probe below (and
    // every scan) has on NODE_PATH.
    let install = typescript_install_command(&install_dir);
    let probe = Command::new("node")
        .arg("-e")
        .arg(TS_PROBE)
        .current_dir(&helper_dir)
        .env("NODE_PATH", node_path_for(root))
        .output();
    match probe {
        Err(_) => Check::new("retrievers", gap, label)
            .detail("`node` could not be run to probe the compiler")
            .remedy("install node with your system package manager"),
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            match o.status.code() {
                Some(0) => Check::new("retrievers", Status::Pass, label).detail(stdout),
                Some(4) => Check::new("retrievers", gap, label)
                    .detail(format!(
                        "found {stdout}, which does NOT expose the compiler API tsindex drives \
                         (npm's `typescript` now resolves to the native port)"
                    ))
                    .remedy(install)
                    .fixable(),
                _ => Check::new("retrievers", gap, label)
                    .detail(format!("not installed where node can find it (pin: {req})"))
                    .remedy(install)
                    .fixable(),
            }
        }
    }
}

/// The compiler probe, run with cwd at the helper dir and NODE_PATH pointed at
/// the scanned repo — the same resolution tsindex itself gets. Exit 4 mirrors
/// the helper's own HELPER_EXIT_PREREQ_MISSING for "present but wrong".
const TS_PROBE: &str =
    "let ts; try { ts = require('typescript'); } catch (e) { process.exit(3); }\n\
     if (!ts || typeof ts.createProgram !== 'function' || !ts.sys) {\n\
       console.log('typescript ' + ((ts && ts.version) || 'unknown'));\n\
       process.exit(4);\n\
     }\n\
     console.log('typescript ' + ts.version + ' at ' + require.resolve('typescript'));";

/// Config and credentials, read through `rvl-data` so this stays a VIEW of
/// what `status` reports rather than a second opinion about it. Network-free
/// on purpose: a doctor that hangs on a captive-portal DNS lookup is a doctor
/// nobody runs.
fn config_checks() -> Vec<Check> {
    let mut out = Vec::new();
    match rvl_data::config::resolve() {
        Err(e) => out.push(
            Check::new("config", Status::Fail, "config file")
                .detail(format!("could not be read: {e}"))
                .remedy(format!("run `{BIN} login`")),
        ),
        Ok(r) if r.cfg.api_key.is_empty() => out.push(
            Check::new("config", Status::Warn, "credentials")
                .detail("not configured; deterministic scans still run against the spec cache")
                .remedy(format!(
                    "run `{BIN} login`, or set RVL_API_KEY for headless/CI use"
                )),
        ),
        Ok(r) => {
            // The exact lines `status` prints, from `status`'s own formatter.
            for line in rvl_data::auth::status_header(
                r.context.as_deref(),
                &r.cfg,
                env!("CARGO_PKG_VERSION"),
            )
            .lines()
            .skip(1)
            {
                let (label, detail) = line.split_once(": ").unwrap_or((line, ""));
                out.push(
                    Check::new("config", Status::Pass, label.to_string())
                        .detail(detail.to_string()),
                );
            }
            out.push(
                Check::new("config", Status::Pass, "connection")
                    .detail(format!("not probed here; run `{BIN} status` to check it")),
            );
        }
    }
    out
}

fn spec_cache_checks() -> Vec<Check> {
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            return vec![Check::new("spec cache", Status::Fail, "config").detail(e.to_string())]
        }
    };
    let mut out = Vec::new();
    let store = match rvl_cache::CacheStore::open(&cfg.cache_dir) {
        Ok(s) => s,
        Err(e) => {
            return vec![Check::new("spec cache", Status::Fail, "store")
                .detail(format!("{}: {e}", cfg.cache_dir.display()))];
        }
    };
    let keyset = match crate::keyset::trusted_keyset() {
        Ok(k) => k,
        Err(e) => {
            return vec![Check::new("spec cache", Status::Fail, "keyset").detail(format!("{e}"))];
        }
    };
    match store.load(&keyset, &rvl_cache::today_utc()) {
        Ok(loaded) => {
            out.push(
                Check::new("spec cache", Status::Pass, "installed").detail(format!(
                    "{} (schema {}, {:?})",
                    loaded.envelope.content_version, loaded.envelope.schema, loaded.source
                )),
            );
            if let Some(note) = loaded.staleness_note {
                out.push(
                    Check::new("spec cache", Status::Warn, "freshness")
                        .detail(note)
                        .remedy(format!("run `{BIN} sync`")),
                );
            }
            out.extend(api_spec_checks(&loaded.envelope));
        }
        Err(_) => {
            // No commercial tier. An OSS-only install still
            // scans on the vocabulary baseline, and the doctor has to agree
            // with the scan: that is a keyless install, not a broken one.
            // `is_dir` first: `subdir_store` opens with `create_dir_all`, and
            // a read-only diagnostic must not leave an `oss/` behind.
            let today = rvl_cache::today_utc();
            let oss = if cfg.cache_dir.join(rvl_cache::OSS_DIR).is_dir() {
                store
                    .subdir_store(rvl_cache::OSS_DIR)
                    .and_then(|s| s.load(&keyset, &today))
            } else {
                Err(anyhow::anyhow!("no OSS tier"))
            };
            match oss {
                Ok(loaded) => {
                    out.push(
                        Check::new("spec cache", Status::Pass, "installed").detail(format!(
                            "OSS tier {} (schema {}, {:?}); no commercial tier",
                            loaded.envelope.content_version, loaded.envelope.schema, loaded.source
                        )),
                    );
                    if let Some(note) = loaded.staleness_line(rvl_cache::Tier::Oss) {
                        out.push(
                            Check::new("spec cache", Status::Warn, "freshness")
                                .detail(note)
                                .remedy(format!("run `{BIN} sync`")),
                        );
                    }
                    out.push(commercial_tier_missing_check(!cfg.org_key.is_empty()));
                }
                Err(_) => out.push(
                    // FAIL, not WARN: without a verifiable cache the
                    // deterministic scan exits 1 rather than degrading. That
                    // is a gap in exactly the sense this command's exit code
                    // reports.
                    Check::new("spec cache", Status::Fail, "installed")
                        .detail("no verifiable spec cache; a deterministic scan cannot run")
                        .remedy(format!(
                            "run `{BIN} sync` (or `{BIN} cache import` for an air-gapped install)"
                        )),
                ),
            }
        }
    }
    out
}

/// The OSS tier loaded and the commercial one did not. Which of the two
/// causes applies is decided by the same field `sync` gates on: no key
/// means the lanes were never fetched, by design; a key with no verifiable
/// commercial tier means `sync` never ran, failed, or the artifact was
/// quarantined by the signature or schema check, which is exactly the class
/// of corpus fault this command exists to surface, never a Pass.
fn commercial_tier_missing_check(has_key: bool) -> Check {
    if has_key {
        Check::new("spec cache", Status::Warn, "commercial tier")
            .detail(
                "API key configured but no verifiable commercial tier loaded (never synced, \
                 or the artifact was quarantined)",
            )
            .remedy(format!("run `{BIN} sync`"))
    } else {
        // The judgment lanes ride only in the commercial tier. The note
        // `sync` prints, restated where a reader who wonders why nothing
        // ever blocks will look.
        Check::new("spec cache", Status::Pass, "judgment lanes").detail(
            "not layered: no API key, so the commercial judgment lanes were \
             not synced. Set RVL_API_KEY (or `api_key` in \
             ~/.revelara/config.yaml) to layer them",
        )
    }
}

/// Installed, verified and fresh is not the same as POPULATED. Counted on the
/// same parse the scan runs, so the doctor and the COVERAGE block cannot
/// disagree about what the artifact holds. A WARN, never a FAIL: the scan
/// still runs, it just judges nothing.
fn api_spec_checks(env: &rvl_cache::Envelope) -> Vec<Check> {
    let parsed = serde_json::to_string(&env.specs)
        .map_err(anyhow::Error::from)
        .and_then(|t| rvl_spec::SpecCache::load(&t));
    match parsed {
        Ok(cache) if cache.api_count() == 0 => vec![Check::new(
            "spec cache",
            Status::Warn,
            "spec cache carries 0 API specs (commercial tier)",
        )
        .detail("every API surface abstains as no_spec, so a scan reads clean over unjudged code")
        .remedy(format!(
            "run `{BIN} sync`; if it persists, the published artifact is empty (report it)"
        ))],
        Ok(cache) => vec![
            Check::new("spec cache", Status::Pass, "API specs").detail(format!(
                "{} API spec(s), {} config spec(s)",
                cache.api_count(),
                cache.config_count()
            )),
        ],
        Err(e) => vec![
            Check::new("spec cache", Status::Warn, "spec payload").detail(format!(
                "did not parse: {e}; a scan will fail to load this tier"
            )),
        ],
    }
}

/// Delegated wholesale to `hook doctor`, which already answers
/// this question. Folding it in rather than reimplementing it is the point:
/// the day the hook shim's marker changes, one file changes.
fn hook_checks(root: &Path) -> Vec<Check> {
    let git_root = match hook::git_toplevel(root) {
        Ok(r) => r,
        Err(_) => {
            return vec![Check::new("hooks", Status::Warn, "git repository")
                .detail("not inside one, so there is nowhere to install a scan gate")];
        }
    };
    let path_env = std::env::var("PATH").unwrap_or_default();
    hook::doctor_checks(&git_root, &path_env)
        .into_iter()
        .map(|c| {
            // `hook doctor`'s details already END in the command to run
            // ("run `rvl hook install --pre-commit`"). Appending a generic
            // remedy under those would print the same instruction twice, so
            // one is added only where the detail carries none.
            let has_command = c.detail.contains("run `") || c.detail.contains("run rvl");
            let mut out = Check::new("hooks", c.status, c.label).detail(c.detail);
            if c.status != Status::Pass && !has_command {
                out = out.remedy(format!("run `{BIN} hook install` to wire the scan gate"));
            }
            out
        })
        .collect()
}

// --- --fix ---

/// Announce, then act. Never the other way round: a command that installs
/// software must say what it is about to install while the user can still
/// stop it.
fn announce(what: &str) {
    eprintln!("doctor --fix: {what}");
}

fn apply_fixes(root: &Path) {
    let langs = detect_languages(root);
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("doctor --fix: config could not be read, nothing done: {e}");
            return;
        }
    };
    let mut acted = false;
    // RVL_OFFLINE is the binary's kill switch for reaching the network,
    // and it binds here too: an npm install and a spec-cache sync are both
    // fetches. An operator who set it meant it, so those two repairs are
    // PRINTED instead. Extraction and the csindex build are purely local and
    // still run.
    if cfg.offline {
        eprintln!("doctor --fix: RVL_OFFLINE=1, so no repair will reach the network");
    }

    // (1) Materialize the scripted retrievers this binary carries. `ensure` is
    // content-addressed, so this is a no-op on a healthy machine and a repair
    // on a truncated or hand-edited one.
    for &lang in &langs {
        let Some(emb) = embedded_for(lang) else {
            continue;
        };
        let already = embedded_helpers::cache_root()
            .map(|r| r.join(emb.file_name).is_file())
            .unwrap_or(false);
        match embedded_helpers::ensure(emb) {
            Ok(p) if !already => {
                announce(&format!("extracted {} to {}", emb.file_name, p.display()));
                acted = true;
            }
            Ok(_) => {}
            Err(e) => eprintln!("doctor --fix: could not extract {}: {e:#}", emb.file_name),
        }
    }

    // (2) The PINNED typescript, into the helper dir where tsindex looks. Only
    // when the lane is actually broken: re-running --fix must not reinstall a
    // working compiler.
    if langs.contains(&Lang::TypeScript) {
        let c = typescript_compiler_check(root, Status::Fail);
        if c.status != Status::Pass && c.fixable {
            if let Some(cmd) = &c.remedy {
                if cfg.offline {
                    eprintln!("doctor --fix: offline, so run this yourself when online:\n  {cmd}");
                } else if find_on_path("npm").is_some() {
                    announce(&format!("installing the pinned TypeScript compiler: {cmd}"));
                    run_shellless(cmd);
                    acted = true;
                } else {
                    eprintln!(
                        "doctor --fix: `npm` is not installed, so this must be run by hand:\n  {cmd}"
                    );
                }
            }
        }
    }

    // (3) csindex, but only when BOTH the SDK and the project source are
    // already here. We refuse to clone a repository or install an SDK on
    // someone's behalf; that is the "printed, never run" half of the contract.
    if langs.contains(&Lang::CSharp) && resolve_helper(Lang::CSharp).is_err() {
        match (find_on_path("dotnet"), csindex_project_dir()) {
            (Some(_), Some(proj)) => {
                let cmd = csindex_build_command(&proj);
                announce(&format!("building csindex (this takes a minute): {cmd}"));
                run_shellless(&cmd);
                acted = true;
            }
            (None, _) => eprintln!(
                "doctor --fix: no .NET SDK on PATH. Install .NET 8, then:\n  {}",
                missing_helper_hint(Lang::CSharp)
            ),
            (Some(_), None) => eprintln!(
                "doctor --fix: a .NET SDK is present but the csindex project is not on this \
                 machine, so the build cannot be run from here:\n  {}",
                missing_helper_hint(Lang::CSharp)
            ),
        }
    }

    // (4) The spec cache, ONLY when credentials are already configured. A
    // fetch is idempotent and needs no privileges, but inventing credentials
    // is not something a repair can do.
    if !cfg.offline && !cfg.org_key.is_empty() && !spec_cache_is_installed(&cfg) {
        announce("refreshing the spec cache from the Revelara API");
        let fetcher = rvl_cache::HttpFetcher {
            base_url: cfg.base_url.clone(),
            org_key: cfg.org_key.clone(),
        };
        if let (Ok(store), Ok(keyset)) = (
            rvl_cache::CacheStore::open(&cfg.cache_dir),
            crate::keyset::trusted_keyset(),
        ) {
            let outcome = rvl_cache::sync(&store, &fetcher, &keyset, cfg.offline);
            match outcome {
                rvl_cache::SyncOutcome::NotPublished { url } => eprintln!(
                    "doctor --fix: spec cache: {}",
                    rvl_cache::not_published_message(&url)
                ),
                outcome => eprintln!("doctor --fix: spec cache: {outcome:?}"),
            }
        }
        acted = true;
    }

    if !acted {
        eprintln!("doctor --fix: nothing to repair.");
    }
}

fn spec_cache_is_installed(cfg: &Config) -> bool {
    let Ok(store) = rvl_cache::CacheStore::open(&cfg.cache_dir) else {
        return false;
    };
    let Ok(keyset) = crate::keyset::trusted_keyset() else {
        return false;
    };
    store.load(&keyset, &rvl_cache::today_utc()).is_ok()
}

/// Run a remedy command WITHOUT a shell.
///
/// The commands here are ours and contain no shell syntax, and going through
/// `sh -c` would turn a path with a space in it — a home directory on macOS,
/// routinely — into a word-splitting bug. Quotes in the printed form are for
/// the human copying it; they are stripped here.
fn run_shellless(cmd: &str) {
    let parts: Vec<String> = cmd
        .split_whitespace()
        .map(|w| w.trim_matches('"').to_string())
        .collect();
    let Some((program, args)) = parts.split_first() else {
        return;
    };
    match Command::new(program).args(args).status() {
        Ok(s) if s.success() => {}
        Ok(s) => eprintln!("doctor --fix: `{program}` exited {s}; the gap above remains"),
        Err(e) => eprintln!("doctor --fix: could not run `{program}`: {e}"),
    }
}

fn csindex_build_command(project: &Path) -> String {
    format!(
        "dotnet build {} -c Release -o {}",
        project.display(),
        csindex_install_dir().display()
    )
}

/// Where a built csindex must land: the canonical per-helper dir resolution
/// already searches, so the build IS the install.
fn csindex_install_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    home.join(".revelara").join("helpers").join("csindex")
}

/// The csindex project on THIS machine, if it is here at all: a clone of the
/// rvl repository (running the doctor from inside one, or a source build
/// whose binary sits under the same tree). Returns `None` for the ordinary
/// `brew install` case, where the honest answer is to print the clone command.
fn csindex_project_dir() -> Option<PathBuf> {
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Some(dir) = std::env::var_os("RVL_SRC") {
        starts.push(PathBuf::from(dir));
    }
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            starts.push(d.to_path_buf());
        }
    }
    for start in starts {
        let mut dir = Some(start.as_path());
        while let Some(d) = dir {
            let proj = d.join("helpers").join("csindex");
            if proj.join("csindex.csproj").is_file() {
                return Some(proj);
            }
            dir = d.parent();
        }
    }
    None
}

// --- rendering ---

fn render_text(root: &Path, checks: &[Check], worst: Status, fixed: bool) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let shown = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let _ = writeln!(o, "{BIN} doctor — {}", shown.display());
    let mut section = "";
    for c in checks {
        if c.section != section {
            section = c.section;
            let _ = writeln!(o, "\n{}", section.to_uppercase());
        }
        if c.detail.is_empty() {
            let _ = writeln!(o, "  {:<5} {}", c.status.as_str(), c.label);
        } else {
            let _ = writeln!(o, "  {:<5} {}: {}", c.status.as_str(), c.label, c.detail);
        }
        if c.status != Status::Pass {
            if let Some(r) = &c.remedy {
                let _ = writeln!(o, "        fix: {r}");
            }
        }
    }
    let gaps = checks.iter().filter(|c| c.status == Status::Fail).count();
    let auto = checks
        .iter()
        .filter(|c| c.status != Status::Pass && c.fixable)
        .count();
    let _ = writeln!(o);
    if worst == Status::Fail {
        let _ = write!(
            o,
            "{gaps} gap(s) remain; this repo cannot be scanned honestly yet"
        );
        if auto > 0 && !fixed {
            let _ = write!(o, " — `{BIN} doctor --fix` can close {auto} of them");
        }
        let _ = writeln!(o, ".");
    } else {
        let _ = writeln!(
            o,
            "everything this repo needs is in place; run `{BIN} scan`."
        );
    }
    o
}

fn render_json(root: &Path, checks: &[Check], worst: Status) -> String {
    let shown = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let rows: Vec<serde_json::Value> = checks
        .iter()
        .map(|c| {
            serde_json::json!({
                "section": c.section,
                "status": c.status.as_str(),
                "label": c.label,
                "detail": c.detail,
                "remedy": c.remedy,
                "fixable": c.fixable,
            })
        })
        .collect();
    let doc = serde_json::json!({
        "path": shown.display().to_string(),
        "status": worst.as_str(),
        "checks": rows,
    });
    format!(
        "{}\n",
        serde_json::to_string_pretty(&doc).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- a language the scan skips needs no helper ---

    /// The scan does not read a language found only in test material, so the
    /// doctor must not send anyone to install a toolchain for it. It still
    /// names the language: the skip has to be visible here too.
    #[test]
    fn a_language_the_scan_skips_is_reported_as_skipped_not_as_a_gap() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("go.mod"), "module x\n").unwrap();
        std::fs::write(root.join("main.go"), "package main\n").unwrap();
        std::fs::create_dir_all(root.join("testdata")).unwrap();
        std::fs::write(root.join("testdata/sample.cs"), "class C {}\n").unwrap();

        let checks = retriever_checks(root, &detect_languages(root));
        let cs = checks
            .iter()
            .find(|c| c.label == "C# (csindex)")
            .expect("the skipped language is still named");
        assert_eq!(cs.status, Status::Pass);
        assert!(cs.remedy.is_none(), "nothing to install: {:?}", cs.remedy);
        let detail = &cs.detail;
        assert!(detail.contains("1 file"), "{detail}");
        assert!(detail.contains("--include-tests"), "{detail}");
    }

    // --- an empty commercial API corpus is a doctor finding ---

    fn envelope_with(specs: serde_json::Value) -> rvl_cache::Envelope {
        serde_json::from_value(serde_json::json!({
            "schema": 1,
            "content_version": "2026-09-17.1",
            "specs": specs,
        }))
        .expect("test envelope")
    }

    /// The doctor has to say what the scan's COVERAGE block now says: zero API
    /// specs, every surface abstains.
    #[test]
    fn zero_api_specs_in_the_commercial_tier_is_a_warn() {
        let checks = api_spec_checks(&envelope_with(serde_json::json!({
            "apis": [],
            "configs": []
        })));
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Warn);
        assert_eq!(
            checks[0].label,
            "spec cache carries 0 API specs (commercial tier)"
        );
        assert!(
            checks[0].remedy.as_deref().unwrap_or("").contains("sync"),
            "{:?}",
            checks[0].remedy
        );
    }

    /// The root store not loading has two causes and only one of them is
    /// "keyless install". With a key configured, a missing commercial tier
    /// means `sync` never ran or the artifact was quarantined, and the
    /// doctor must not read that as a healthy OSS-only install.
    #[test]
    fn a_configured_key_with_no_commercial_tier_is_a_warn() {
        let check = commercial_tier_missing_check(true);
        assert_eq!(check.status, Status::Warn);
        assert_eq!(check.label, "commercial tier");
        assert!(check.detail.contains("quarantined"), "{}", check.detail);
        assert!(
            check.remedy.as_deref().unwrap_or("").contains("sync"),
            "{:?}",
            check.remedy
        );
    }

    #[test]
    fn a_keyless_install_with_no_commercial_tier_passes_with_the_lanes_note() {
        let check = commercial_tier_missing_check(false);
        assert_eq!(check.status, Status::Pass);
        assert_eq!(check.label, "judgment lanes");
        assert!(check.detail.contains("RVL_API_KEY"), "{}", check.detail);
        assert!(check.remedy.is_none(), "{:?}", check.remedy);
    }

    #[test]
    fn a_populated_api_section_passes_with_its_count() {
        let checks = api_spec_checks(&envelope_with(serde_json::json!({
            "apis": [{"type": "requests", "method": "get", "site_count": 1,
                      "blocking": "yes", "bounded_by": ["call_arg"],
                      "confidence": 0.95, "rationale": ""}],
            "configs": []
        })));
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Pass);
        assert!(
            checks[0].detail.contains("1 API spec"),
            "{}",
            checks[0].detail
        );
    }

    #[test]
    fn the_typescript_pin_is_read_from_the_helper_not_restated() {
        // If this ever falls back to the literal, `--fix` and tsindex can
        // disagree about which compiler is acceptable, which is the one thing
        // this indirection exists to prevent.
        let parsed = parse_ts_requirement(embedded_helpers::TSINDEX.contents)
            .expect("tsindex.js must declare TS_REQUIREMENT for the doctor to read");
        assert!(
            parsed.starts_with('^') || parsed.starts_with('~') || parsed.starts_with('>'),
            "the pin must be a semver range, got {parsed:?}"
        );
        assert_eq!(ts_requirement(), parsed);
    }

    /// A compiler installed with the printed command is found by the probe,
    /// in the directory that outlives an upgrade; one without the compiler
    /// API is still refused, with the same command as the fix.
    #[test]
    fn the_compiler_in_the_shared_install_dir_is_found() {
        if find_on_path("node").is_none() {
            rvl_testgate::skip(
                "the_compiler_in_the_shared_install_dir_is_found",
                "`node` is not installed",
            );
            return;
        }
        let _guard = embedded_helpers::env_lock();
        let helpers = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        std::env::remove_var("NODE_PATH");
        std::env::set_var(embedded_helpers::HELPER_DIR_ENV, helpers.path());
        let dir = typescript_install_dir().unwrap();
        let pkg = dir.join("node_modules").join("typescript");
        std::fs::create_dir_all(&pkg).unwrap();
        let stub = |api: &str| {
            std::fs::write(
                pkg.join("index.js"),
                format!("module.exports = {{ version: '5.9.3'{api} }};\n"),
            )
            .unwrap();
        };

        stub(", createProgram() {}, sys: {}");
        let found = typescript_compiler_check(repo.path(), Status::Fail);
        stub("");
        let refused = typescript_compiler_check(repo.path(), Status::Fail);
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);

        assert_eq!(found.status, Status::Pass, "{}", found.detail);
        // Temp dirs can sit behind a symlink (macOS), so compare real paths.
        let at = found.detail.split_once(" at ").map(|(_, path)| path);
        assert!(
            at.and_then(|path| std::fs::canonicalize(path).ok())
                .is_some_and(|path| path.starts_with(std::fs::canonicalize(&pkg).unwrap())),
            "{}",
            found.detail
        );
        assert_eq!(refused.status, Status::Fail, "{}", refused.detail);
        assert_eq!(
            refused.remedy.as_deref(),
            Some(typescript_install_command(&dir).as_str())
        );
    }

    #[test]
    fn parse_ts_requirement_ignores_a_file_without_the_pin() {
        assert_eq!(parse_ts_requirement("const x = 1;\n"), None);
        assert_eq!(
            parse_ts_requirement("const TS_REQUIREMENT = '^9.0.0';"),
            Some("^9.0.0".to_string())
        );
    }

    #[test]
    fn native_helpers_are_probed_not_waved_through() {
        // The roll-call must not invent an INTERPRETER for goindex/cindex/
        // rustindex, or a Go shop would be told to install node...
        assert_eq!(runtime_for(HelperKind::Executable), None);
        assert_eq!(runtime_for(HelperKind::PyScript), Some("python3"));
        assert_eq!(runtime_for(HelperKind::NodeScript), Some("node"));
        assert_eq!(runtime_for(HelperKind::DotnetAssembly), Some("dotnet"));
        assert_eq!(runtime_for(HelperKind::JavaSource), Some("java"));

        // ...but `None` no longer short-circuits to a PASS:
        // the old row said "native — no runtime prereq", which was false for
        // all three native lanes (goindex shells `go`, cindex dlopens
        // libclang, rustindex needs rust-analyzer + a cargo workspace), so
        // doctor said PASS while the scan's own lane failed. Native lanes
        // route through native_lane_checks; a cindex whose engine probe
        // cannot even run must be a gap that says so, never a silent PASS.
        let helper = crate::ResolvedHelper {
            path: PathBuf::from("/nonexistent/cindex-for-doctor-test"),
            kind: HelperKind::Executable,
            source: "bundled".into(),
        };
        let checks = native_lane_checks(
            Lang::CCpp,
            &helper,
            Status::Fail,
            "C/C++ (cindex)".to_string(),
            "cindex (bundled)",
        );
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Status::Fail);
        assert!(
            checks[0].detail.contains("libclang"),
            "the gap must name what was being probed: {}",
            checks[0].detail
        );
        assert!(
            !checks[0].detail.contains("no runtime prereq"),
            "the false claim this change deletes must not come back"
        );
    }

    #[test]
    fn an_infrastructure_only_repo_is_not_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main.tf"), "resource \"x\" \"y\" {}\n").unwrap();
        let checks = repo_checks(dir.path(), &[]);
        assert!(
            checks.iter().all(|c| c.status == Status::Pass),
            "a repo with no scannable source needs no helper, so it must not read as broken"
        );
    }

    #[test]
    fn a_language_with_no_retriever_anywhere_is_reported_but_not_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.rb"), "puts 1\n").unwrap();
        let checks = repo_checks(dir.path(), &[]);
        let row = checks
            .iter()
            .find(|c| c.label == "no retriever exists")
            .expect("Ruby must be named, not silently dropped");
        assert_eq!(
            row.status,
            Status::Warn,
            "nothing the reader installs makes it readable, so it must not fail the exit code"
        );
        assert!(row.detail.contains("Ruby"), "{}", row.detail);
        assert!(
            row.remedy.is_none(),
            "a remedy that does not exist must not be printed"
        );
    }

    #[test]
    fn the_csindex_build_lands_where_resolution_already_looks() {
        // The whole point of an earlier change's fourth slot: the build IS the install,
        // so the command must target the canonical dir and never end in "now
        // export RVL_CSINDEX=...".
        let cmd = csindex_build_command(Path::new("/src/helpers/csindex"));
        assert!(cmd.contains(".revelara/helpers/csindex"), "{cmd}");
        assert!(!cmd.contains("RVL_CSINDEX"), "{cmd}");
    }

    #[test]
    fn json_render_is_machine_readable_and_carries_every_row() {
        let checks = vec![
            Check::new("repo", Status::Pass, "languages").detail("Go"),
            Check::new("retrievers", Status::Fail, "C# (csindex)")
                .detail("not resolved")
                .remedy("dotnet build ...")
                .fixable(),
        ];
        let doc: serde_json::Value =
            serde_json::from_str(&render_json(Path::new("."), &checks, Status::Fail)).unwrap();
        assert_eq!(doc["status"], "FAIL");
        assert_eq!(doc["checks"].as_array().unwrap().len(), 2);
        assert_eq!(doc["checks"][1]["fixable"], true);
        assert_eq!(doc["checks"][1]["remedy"], "dotnet build ...");
    }

    #[test]
    fn the_text_report_names_a_command_for_every_non_passing_row() {
        let checks = vec![Check::new("spec cache", Status::Fail, "installed")
            .detail("no verifiable spec cache")
            .remedy("run `rvl sync`")];
        let text = render_text(Path::new("."), &checks, Status::Fail, false);
        assert!(text.contains("fix: run `rvl sync`"), "{text}");
        assert!(text.contains("gap(s) remain"), "{text}");
    }
}
