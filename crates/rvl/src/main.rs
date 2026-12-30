use std::io::IsTerminal;
mod agent;
mod autosync;
mod base_ref;
mod blend;
mod budget;
mod changed;
mod child;
mod compat;
mod config_lane;
mod context_files;
mod decision;
mod devscope;
mod doctor;
mod embedded_helpers;
mod empty_flag;
mod force;
mod help_text;
mod helper_drift;
mod hook;
mod init;
mod keyset;
mod out_doc;
mod progress;
mod proto_builders;
mod reindex_queue;
mod render;
mod report;
mod service_check;
mod waiver;

use anyhow::Context as _;
use clap::{Parser, Subcommand};
use rvl_cache::{
    offline_from_env, CacheStore, HttpFetcher, Keyset, OssHttpFetcher, SyncOutcome, TierFilter,
};
use rvl_data::BIN;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// EXIT-CODE CONTRACT. `rvl scan` is wired into pre-commit
/// hooks and CI gates, so the exit code IS the gate:
///
/// * `0` — the scan completed and nothing blocking remains after waivers
///   ("commit clean").
/// * `1` — the scan could not complete: no verifiable spec cache, a retriever
///   error (a helper past its time limit included) under `--strict`, an IO
///   failure. The SCANNER broke; the code was
///   never judged. (`ExitCode::FAILURE`, and `rvl_data::Failure::runtime`.)
/// * `2` — usage error: an unknown or invalid flag/argument. (clap's default,
///   and `rvl_data::Failure::usage`.)
/// * `3` — the scan completed and BLOCKING findings remain: fix or suppress
///   them. This is the gate firing.
/// * `4` — an `--incremental` scan read no code site, or the scan budget cut
///   it short outside a hook: see [`EXIT_UNREAD`].
///
/// "Blocked" gets its own code instead of reusing `1` because a hook must be
/// able to distinguish "your code has a problem" from "the scanner is broken",
/// and `1`/`2` already mean the latter two things throughout this binary. That
/// makes the contract additive: no previously non-zero code changed meaning,
/// only the previously-and-wrongly-zero blocked case moved.
const EXIT_BLOCKED: u8 = 3;

/// `4`: an `--incremental` scan read NO code site because the code it was
/// asked about went unread: a helper failed, was killed, or emitted nothing,
/// or the scan budget ran out. Also when the scan budget ran out with only
/// part of the change read: part of a change has no verdict on the change.
/// Not under `--hook`, where a budget cut fails open (`0`, or `3` over what
/// was read): the installed hook stops the commit on any nonzero exit, and the
/// hook budget exists so a commit never waits on the scan. A helper that
/// failed for another reason still exits `4` there.
/// Not `3`, because nothing was judged, and not
/// `1`, because the other lanes did run and report. A change with no code to
/// read (docs, config, code without call sites) is not this case and exits
/// `0`. A full scan keeps failing open here; `--strict` still turns any
/// degradation into `1` before a verdict is printed.
const EXIT_UNREAD: u8 = 4;

#[derive(Parser)]
#[command(name = rvl_data::BIN, version, about = "Revelara reliability scanner")]
struct Cli {
    /// Named context from ~/.revelara/config.yaml to use for this command
    /// (beats RVL_CONTEXT and current_context; see `rvl config get-contexts`)
    #[arg(long, global = true, value_name = "NAME",
          value_parser = clap::builder::NonEmptyStringValueParser::new())]
    context: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

/// `Scan` carries every scan flag inline and so dwarfs the other variants.
/// Boxing it to even the sizes would buy nothing measurable — exactly ONE of
/// these is ever constructed, from argv, once per process, and it is consumed
/// immediately — while costing the clap derive its flat field list and every
/// dispatch site an extra deref. The lint is about enums held in bulk; this
/// one is held in a single `Option<Cmd>`.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Scan a repo against the signed spec cache: spec matching, propagation,
    /// triage. Deterministic, no model calls. With no `--retrieved`, rvl
    /// detects the languages under PATH and runs the matching retriever helper
    /// itself; `--retrieved` is an escape hatch for a prebuilt packet stream.
    ///
    /// Exit codes: 0 = clean, 3 = BLOCKING findings remain (the gate fires),
    /// 1 = the scan could not complete, 2 = usage error, 4 = an
    /// `--incremental` scan read no code site or ran out of scan budget.
    ///
    /// SUBMISSION MODE: when `--scan-dir`, `--file`, `--stdin`, or
    /// `--service` is present, this command instead submits risk findings to
    /// the Revelara risk register, as in `rvl scan --service <name>
    /// --scan-dir <dir>`. The deterministic scan above is untouched when none
    /// of those flags appear.
    // Submission mode is rvl-cli parity: same flags and wire
    // contract, so plugin skill content works against this binary verbatim.
    //
    // `digest`, `finalize` and `report` are real subcommands, so a directory
    // of one of those names is scanned as `./digest`. No scan flag combines
    // with them. clap's generated `help` subcommand is off: it would take one
    // more name from PATH, and `scan --help` already lists the three.
    #[command(args_conflicts_with_subcommands = true, disable_help_subcommand = true)]
    Scan {
        #[command(subcommand)]
        tool: Option<ScanTool>,
        /// Repo/dir to scan (default: current directory). Ignored when
        /// `--retrieved` is given.
        path: Option<PathBuf>,
        /// Escape hatch: a prebuilt retriever packet stream (JSONL). When
        /// present, helper orchestration is skipped entirely.
        #[arg(long)]
        retrieved: Option<PathBuf>,
        /// DEV ONLY: bypass the signed cache and load specs from a file.
        /// Loudly announced; never silent.
        #[arg(long)]
        specs_file: Option<PathBuf>,
        /// Pin the spec cache content_version (one, or a comma-separated
        /// list with one per tier) so a CI gate is reproducible across time.
        /// The scan refuses to run on anything else, and a pinned scan never
        /// starts a background cache check. Also RVL_SPEC_VERSION.
        #[arg(long)]
        spec_version: Option<String>,
        /// DEV ONLY: override the signed cache's judgments with a JSON array.
        /// The ratified corpus ships inside the cache, so no flag is needed;
        /// this is loudly announced when used. Unjudged classes still surface,
        /// they are never dropped.
        #[arg(long)]
        judgments: Option<PathBuf>,
        /// Load the OSS tier alone, even when a commercial tier is installed,
        /// so the scan behaves exactly like a no-key install: vocabulary lanes
        /// only, no judgments, everything advisory except lanes that carry
        /// their own severity (secrets). A load filter: `sync` is untouched
        /// and nothing is uninstalled. Announced on stderr on every run.
        #[arg(long, conflicts_with_all = ["specs_file", "judgments"])]
        oss_only: bool,
        /// Write findings JSON here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Color output: auto (default), always, or never. NO_COLOR is honored.
        #[arg(long)]
        color: Option<String>,
        /// Warm re-scan: reuse the persistent packet index and re-retrieve only
        /// files it no longer matches. Ignored when `--retrieved` is given.
        #[arg(long)]
        incremental: bool,
        /// Fail CLOSED when the scan budget is exhausted or a retriever errors
        /// or times out (CI), with exit 1. Default is fail-open: degrade to the
        /// reused portion so a scan never blocks.
        #[arg(long)]
        strict: bool,
        /// Wall-clock budget for the scan's helpers and agent calls together
        /// (e.g. 90, 90s, 15m, 1h; 0 for none). A helper still running when
        /// it runs out is killed with its process group and its language is
        /// reported degraded; `--strict` makes that exit 1. Default 30m, 10s
        /// under `--hook pre-commit` and 2m under `--hook pre-push`, or
        /// `scanner.timeout` in `.revelara.yaml`. Not `--timeout`, which is
        /// the submission-mode HTTP timeout.
        #[arg(long, value_name = "DURATION", value_parser = budget::parse_limit)]
        scan_budget: Option<budget::Limit>,
        /// Timeout for any one helper run (same format; 0 for none). Default
        /// 20m, or `scanner.helper_timeout` in `.revelara.yaml`.
        #[arg(long, value_name = "DURATION", value_parser = budget::parse_limit)]
        helper_timeout: Option<budget::Limit>,
        /// Also scan test code for API surfaces. By default the
        /// Python and TypeScript retrievers skip test paths (`tests/`,
        /// `e2e/`, `*.test.ts`, `conftest.py`, the Playwright/Jest/Vitest
        /// configs, ...) the way the Go retriever has always skipped
        /// `_test.go`, and COVERAGE reports how many files that was. Full
        /// scans only: the incremental index is built with the skip in place,
        /// so `--incremental` refuses this flag rather than honoring it for the
        /// re-parsed files alone.
        #[arg(long)]
        include_tests: bool,
        /// Print more detail on stderr: how many credential-shaped lines the
        /// secret scan judged safe, by kind, and how a hook scan read the
        /// changed TypeScript and Java.
        #[arg(long)]
        verbose: bool,
        // Delta gating is an earlier change; the changed set being git's rather
        // than the packet index's is an earlier change.
        /// Report and gate ONLY on findings in the files this change touched.
        /// The changed set comes from GIT, never from the packet index:
        /// staged paths under `--hook pre-commit`,
        /// the pushed range under `--hook pre-push`, otherwise the working
        /// tree against HEAD. Outside a git work tree the scan REFUSES rather
        /// than widening to the whole repository. Requires `--incremental`,
        /// which is the only path that implements the scoping. Without it,
        /// `--incremental` is an index-reuse
        /// optimization only: it re-retrieves just the stale files but still
        /// reports the WHOLE repo, so a one-file docs commit surfaces the same
        /// rows as a nine-file code commit. That is the right shape for a
        /// manual audit and the wrong one for a commit hook, where findings you
        /// did not introduce are noise you learn to ignore.
        #[arg(long)]
        changed_only: bool,
        /// Base ref for `--changed-only`: the gate scopes to `<ref>...HEAD`,
        /// the committed work on this branch since it diverged. THE FLAG IS
        /// THE TOP OF A CHAIN — `--base`,
        /// `RVL_BASE_REF`, `GITHUB_BASE_REF`,
        /// `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, then `.revelara.yaml`
        /// `scanner.base_ref` — so CI needs no flag at all: a GitHub PR event
        /// already exports `GITHUB_BASE_REF`.
        ///
        /// Without it a `--changed-only` run asks the WORKING-TREE question,
        /// which answers "nothing" in a CI pull-request checkout (clean tree,
        /// HEAD at the PR head) and exits 0 having read no files. A base ref
        /// that is set but not present in the clone (a shallow checkout) is a
        /// REFUSAL, never a fallback.
        ///
        /// `--base=` means "not given" and falls through to the next link.
        // an earlier change, rvl-cli parity: the empty-value fall-through is
        // rvl-cli's `!= ""` guard (scan.go:473/500).
        #[arg(long)]
        base: Option<String>,
        /// COMPATIBILITY ALIAS for rvl-cli's `rvl scan --agent`: prints a
        /// one-line deprecation notice and runs the deterministic scan.
        /// Consented hook adjudication is configured separately (`--hook`);
        /// this flag never invokes a model.
        #[arg(long)]
        agent: bool,
        // an earlier change.
        /// Blend the deterministic scan with your own coding agent: the
        /// undecided runtime call sites, and only those, go to the agent (claude/copilot on PATH, `agent:` in
        /// ~/.revelara/config.yaml, or RVL_AGENT_CMD) and its verdicts merge
        /// into a BLEND section. Advisory unless `.revelara.yaml` sets
        /// `scanner.agent_verdicts: gate`. An agent that is vetoed
        /// (RVL_NO_AGENT=1, org force_deny, `scanner.use_agent: deny`),
        /// missing, failing or out of budget fails OPEN, and the footer says
        /// NOT A BLENDED RESULT. Manual scans only: refused with `--hook` and
        /// the v1 hook aliases, which keep the consented hook lane.
        #[arg(long)]
        blend: bool,
        /// rvl-cli v1 COMPATIBILITY ALIAS for `--incremental --changed-only
        /// --hook pre-commit`. v1's `--staged` gated on `git diff --cached`,
        /// the same question `--hook pre-commit` asks. Accepted because v1's
        /// `hook install` wrote it into `.git/hooks/pre-commit`, where no
        /// human can update it before the next `git commit`.
        // an earlier change.
        #[arg(long)]
        staged: bool,
        /// rvl-cli v1 COMPATIBILITY ALIAS for `--incremental --changed-only
        /// --hook pre-push`. Same reason as `--staged`; v1's lefthook snippet
        /// told users to paste this one by hand.
        #[arg(long)]
        pre_push: bool,
        /// rvl-cli v1 COMPATIBILITY ALIAS: `enforce` (v1's default, and the
        /// only mode this binary has) changes nothing; `eval` reports findings
        /// without blocking, exit 0.
        #[arg(long)]
        mode: Option<String>,
        /// Name the git hook this scan runs under (pre-commit|pre-push).
        /// With `--incremental`, enables the CONSENTED hook-mode agent
        /// adjudication lane for delta-scoped undecided sites — OFF by
        /// default at every layer; see `scanner.use_agent` and
        /// `scanner.agent_hooks` in `.revelara.yaml`. The
        /// deterministic scan is unchanged either way; advisory agent verdicts
        /// cannot affect the exit code, and gate-mode verdicts
        /// (`scanner.agent_verdicts: gate`) block exactly like any other
        /// BLOCKING row (exit 3).
        // The hook lane is an earlier change; exit 3 is EXIT_BLOCKED.
        #[arg(long)]
        hook: Option<String>,
        /// Submission mode: service name the findings belong to (selects
        /// submission when combined with --scan-dir/--file/--stdin).
        #[arg(long, short = 's')]
        service: Option<String>,
        /// Submission mode: owning team for the whole submission. Overrides
        /// every `.revelara.yaml` `team:` value (repo-level and per-component)
        /// and creates the team on first sight.
        #[arg(long)]
        team: Option<String>,
        /// Submission mode: project directory the scan describes (default:
        /// cwd); git_commit/git_branch metadata come from here.
        #[arg(long, short = 't', value_parser = empty_flag::path_allowing_empty)]
        target: Option<PathBuf>,
        /// Submission mode: read findings JSON from stdin.
        #[arg(long)]
        stdin: bool,
        /// Submission mode: read findings from a file.
        #[arg(long, short = 'f', value_parser = empty_flag::path_allowing_empty)]
        file: Option<PathBuf>,
        /// Submission mode: merge all *.json part files from a directory.
        /// `--scan-dir=` is guarded `!= ""` by rvl-cli (scan.go:557), so an
        /// empty value means "not given" rather than "the directory named ''".
        #[arg(long, value_parser = empty_flag::path_allowing_empty)]
        scan_dir: Option<PathBuf>,
        /// Submission mode: remove --scan-dir contents after a successful
        /// submit.
        #[arg(long)]
        cleanup_on_success: bool,
        /// Submission mode: validate, normalize, and print the submit
        /// summary (JSON on stdout) without submitting.
        #[arg(long)]
        dry_run: bool,
        /// Submission mode: HTTP submission timeout (e.g. 90, 90s, 2m;
        /// default 60s or RVL_SCAN_TIMEOUT).
        #[arg(long)]
        timeout: Option<String>,
        /// Submission mode: output format (text|json). json mirrors
        /// rvl-cli's CI contract: response JSON on stdout, exit 1 when
        /// critical/high findings were reported.
        #[arg(long)]
        format: Option<String>,
        /// rvl-cli COMPATIBILITY ALIAS for `--format json`: rvl-cli's `--ci`
        /// sets `scan_mode: "ci"`, which is exactly what `--format json`
        /// already selects here. An explicit `--format` wins.
        #[arg(long)]
        ci: bool,
        /// rvl-cli COMPATIBILITY NO-OP. rvl-cli's `--auto-infer` skips its
        /// interactive review prompt, selecting `scan_mode: "auto"`.
        /// Submission here is always non-interactive, so "auto" is already
        /// the default and this flag has nothing left to turn off. Accepted
        /// so rvl-cli invocations keep running.
        #[arg(long)]
        auto_infer: bool,
        /// Submission mode: send the wire value rvl-cli sends for an
        /// INTERACTIVE run, `scan_mode: "review"`. That is all it does —
        /// rvl-cli's confirmation TUI is not ported, and the server's
        /// canonical idempotency key excludes `scan_mode`, so this cannot
        /// change dedup. rvl-cli's precedence applies: `--ci` (i.e.
        /// `--format json`) and `--auto-infer` both win over it.
        #[arg(long)]
        review: bool,
        /// Submission mode: merge a control structure from a SEPARATE JSON
        /// file into this submission. Not the same thing as `stpa submit`,
        /// which ingests a whole STPA model at `/control-structure/model`;
        /// this attaches `control_structure` (and a `repo_url` fallback) to
        /// the scan payload. An in-band control structure wins.
        ///
        /// `path_allowing_empty` for the same reason as --target/--file/
        /// --scan-dir: rvl-cli guards this at scan.go:667 with
        /// `if csFile != ""`, so an empty value means "not given" and the scan
        /// proceeds. clap's stock PathBuf parser rejects an empty path, which
        /// made both spellings exit 2 and contradicted this flag's own
        /// Empty::Absent row (audit 3).
        #[arg(long, value_parser = empty_flag::path_allowing_empty)]
        cs_file: Option<PathBuf>,
    },
    /// Show EXACTLY what a scan would report to the Revelara spec factory about
    /// unknown API surfaces: shape only — `client_type.method`, the language it
    /// was written in, and a site count, NEVER source, file paths, or line
    /// numbers. This visibility IS the privacy feature; you can audit precisely
    /// what would ever leave this machine. Reporting is LOCAL-ONLY today: this
    /// command shows/writes the payload, it does not transmit it. Mirrors
    /// `scan`'s inputs.
    Report {
        /// Repo/dir to scan (default: current directory). Ignored when
        /// `--retrieved` is given.
        path: Option<PathBuf>,
        /// Escape hatch: a prebuilt retriever packet stream (JSONL).
        #[arg(long)]
        retrieved: Option<PathBuf>,
        /// DEV ONLY: bypass the signed cache and load specs from a file.
        #[arg(long)]
        specs_file: Option<PathBuf>,
        /// Load the OSS tier alone, as `scan --oss-only` does, so the report
        /// shows what a no-key install would send.
        #[arg(long, conflicts_with = "specs_file")]
        oss_only: bool,
        /// Warm re-scan: reuse the persistent packet index. Ignored when
        /// `--retrieved` is given.
        #[arg(long)]
        incremental: bool,
        /// Print the exact `Report` JSON payload (what the wire would carry)
        /// instead of the human-readable table.
        #[arg(long)]
        json: bool,
        /// Write the exact `Report` JSON payload to this file.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Show the spec-authoring queue in place of the payload: every
        /// finding with no spec, the surfaces the repository declares itself
        /// and the unresolved ones included, each with its computed quadrant
        /// (deterministic, transferable) and the lane it goes to. LOCAL ONLY:
        /// this view is not the payload and names what the payload leaves out.
        #[arg(long, conflicts_with_all = ["out", "combine"])]
        queue: bool,
        /// Scan nothing: read report payloads written by `--out` (one per
        /// repository) and rank their surfaces by how many of the
        /// repositories have each one, then by site count. `--json` and
        /// `--out` then print and write the combined list.
        #[arg(
            long,
            value_name = "FILE",
            num_args = 1..,
            conflicts_with_all = ["path", "retrieved", "specs_file", "oss_only", "incremental"]
        )]
        combine: Vec<PathBuf>,
    },
    /// Explain one finding as an evidence block: the sites it covers, the
    /// control, and the fix. Takes the same inputs as `scan` plus the finding
    /// id shown in the ladder (e.g. `rvl explain 2ben path/to/repo`).
    Explain {
        /// The finding id from the ladder's `explain:` hint.
        id: String,
        /// Repo/dir to scan (default: current directory). Ignored when
        /// `--retrieved` is given.
        path: Option<PathBuf>,
        /// Escape hatch: a prebuilt retriever packet stream (JSONL).
        #[arg(long)]
        retrieved: Option<PathBuf>,
        #[arg(long)]
        specs_file: Option<PathBuf>,
        #[arg(long)]
        judgments: Option<PathBuf>,
        /// Color output: auto (default), always, or never. NO_COLOR is honored.
        #[arg(long)]
        color: Option<String>,
    },
    /// Waive a finding: append a rule waiver to `./.revelara.yaml` (under
    /// `scanner.waivers`, the same list rvl-cli reads) so it no longer surfaces
    /// as blocking/advisory. Takes the same inputs as `explain` plus the finding
    /// id; the waived rule is the finding's class key `client_type.method`.
    Suppress {
        /// The finding id from the ladder's `explain:`/`suppress:` hint.
        id: String,
        /// Repo/dir to scan and where `.revelara.yaml` is written (default: cwd).
        path: Option<PathBuf>,
        /// Optional audit reason recorded on the waiver.
        #[arg(long)]
        reason: Option<String>,
        /// Optional `YYYY-MM-DD` expiry; after it the waiver is inert. Empty is
        /// open-ended.
        #[arg(long)]
        expires: Option<String>,
        /// Escape hatch: a prebuilt retriever packet stream (JSONL).
        #[arg(long)]
        retrieved: Option<PathBuf>,
        #[arg(long)]
        specs_file: Option<PathBuf>,
        #[arg(long)]
        judgments: Option<PathBuf>,
    },
    /// Refresh the spec cache from the Revelara API (async-safe, never
    /// blocks a scan; RVL_OFFLINE=1 disables all fetches).
    Sync {
        // Hidden: a scan starts it, a person runs plain `sync`.
        /// The check a scan hands off: silent, always exit 0.
        #[arg(long, hide = true)]
        background: bool,
        /// With --background: also sync the decision model bundle, for a
        /// repository that turned the lane on.
        #[arg(long, hide = true, requires = "background")]
        model: bool,
    },
    /// The decision model the scan's model lane runs
    /// (`scanner.decision_model: on` in .revelara.yaml).
    Model {
        #[command(subcommand)]
        cmd: ModelCmd,
    },
    /// Spec-cache maintenance.
    Cache {
        #[command(subcommand)]
        cmd: CacheCmd,
    },
    /// Incremental-scan packet index (content-hash keyed).
    Index {
        #[command(subcommand)]
        cmd: IndexCmd,
    },
    /// Install the Revelara workflow skills and lenses (the /rvl:scan lens
    /// set, CAST/STPA interrogatory workflows, assessment skills) into your
    /// coding-agent harness. Download-only: content is fetched from the
    /// Revelara API, verified, and cached; nothing leaves this machine.
    Skills {
        #[command(subcommand)]
        cmd: SkillsCmd,
    },
    /// rvl-cli parity surface over the same skills machinery: manage the
    /// Revelara plugin content per coding-agent harness (install, update,
    /// list, remove, editors, agents). `plugin agents --json` is the
    /// machine-readable lens listing the scan skill consumes.
    Plugin {
        #[command(subcommand)]
        cmd: PluginCmd,
    },
    /// Initialize Revelara for this repository: write .revelara.yaml with
    /// the project name and detected components, install the plugin skills,
    /// and check credentials.
    // rvl-cli `rvl init` parity.
    Init {
        /// Set project name (default: from git remote or directory name)
        #[arg(long)]
        project: Option<String>,
        /// Skip installing the Revelara plugin for coding agents
        #[arg(long, alias = "skip-skills")]
        skip_plugin: bool,
        /// Overwrite existing config without prompting
        #[arg(long)]
        force: bool,
        /// Accept all auto-detected defaults non-interactively
        #[arg(short = 'y', long)]
        yes: bool,
        /// Skip writing the managed AGENTS.md/CLAUDE.md blocks. rvl-cli
        /// carries this flag on `plugin install`/`update` only; it is
        /// accepted here too so one flag turns the context files off
        /// wherever they would be written.
        #[arg(long)]
        no_context_files: bool,
    },
    /// Service catalog operations for THIS repository. `service check`
    /// reports how the repo's identity aligns with the org catalog:
    /// legacy compound identities the server still sees for this project,
    /// contested (quarantined) services touching this repo, locally
    /// detected components not yet declared, and names the server would
    /// canonicalize - each with the concrete .revelara.yaml edit. Read-only
    /// by default; --fix performs only the additive comment-only edit
    /// (appending undeclared candidates, commented out).
    ///
    /// Exit codes: 0 = no findings, 1 = findings reported, 2 = usage error.
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
    },
    /// Diagnose (and with `--fix`, repair) this machine's ability to scan
    /// THIS repository: the retriever for every language actually present,
    /// which slot it resolved from and whether its runtime exists, plus
    /// credentials, spec cache and git-hook wiring.
    ///
    /// Repo-aware by design: it reports only on languages this tree contains,
    /// so a Go shop is never told about .NET.
    ///
    /// Exit codes: 0 = everything this repo needs is in place, 1 = a gap
    /// remains, 2 = usage error.
    Doctor {
        /// Repo/dir to diagnose (default: current directory).
        path: Option<PathBuf>,
        /// Attempt the safe, idempotent repairs: extract the embedded
        /// helpers, install the PINNED typescript into the helper dir, build
        /// csindex when a .NET SDK and the project source are both already
        /// present, refresh the spec cache when credentials are configured.
        /// Anything needing a package manager or sudo is printed, never run.
        #[arg(long)]
        fix: bool,
        /// Output format (text|json).
        #[arg(long)]
        format: Option<String>,
    },
    /// Install or check the git-hook scan gate: `hook install` writes a
    /// pre-commit/pre-push shim invoking the native deterministic scan;
    /// `hook doctor` preflights it (rvl-cli `rvl hook` parity).
    Hook {
        #[command(subcommand)]
        cmd: hook::HookCmd,
    },
    // --- rvl-cli data-command port: rvl-cli is the output
    // contract (same subcommands/flags, byte-identical --format=json);
    // implementations live in crates/rvl-data with golden-parity suites. ---
    /// Configure Revelara API credentials interactively
    Login,
    /// Remove stored credentials from ~/.revelara/config.yaml
    Logout,
    /// Check connection and authentication status
    Status,
    /// Manage risk lifecycle (list, ready, show, context, stale, resolve, accept)
    Risk {
        #[command(subcommand)]
        cmd: rvl_data::risk::RiskCmd,
    },
    /// Query the reliability controls catalog (list, show)
    Control {
        #[command(subcommand)]
        cmd: rvl_data::control::ControlCmd,
    },
    /// Query the causal factor catalog (list, show, lookup)
    Factor {
        #[command(subcommand)]
        cmd: rvl_data::factor::FactorCmd,
    },
    // `compliance report` is rvl-cli's `rvl report` readiness scorecard,
    // renamed because this binary already spells `report` for the scan
    // privacy-payload preview (item 2).
    /// Compliance framework views. `compliance report` prints the readiness
    /// scorecard for a framework. Readiness/supporting framing only, never
    /// certification.
    Compliance {
        #[command(subcommand)]
        cmd: rvl_data::compliance::ComplianceCmd,
    },
    /// Query the organizational knowledge base (search, graph-search, facts, procedures, patterns, relationships, graph, foresight, enrich, health)
    Knowledge {
        #[command(subcommand)]
        cmd: rvl_data::knowledge::KnowledgeCmd,
    },
    /// Search indexed incident postmortems
    Incident {
        #[command(subcommand)]
        cmd: rvl_data::incident::IncidentCmd,
    },
    /// Manage control evidence (submit, list, verify)
    Evidence {
        #[command(subcommand)]
        cmd: rvl_data::evidence::EvidenceCmd,
    },
    /// Send feedback to the Revelara team
    Feedback {
        #[command(flatten)]
        args: rvl_data::feedback::FeedbackArgs,
    },
    /// Send a bug report to the Revelara team
    Bugreport {
        #[command(flatten)]
        args: rvl_data::feedback::FeedbackArgs,
    },
    /// View and edit CLI configuration (~/.revelara/config.yaml)
    Config {
        #[command(subcommand)]
        cmd: rvl_data::config::ConfigCmd,
    },
    // `stpa submit` is the `stpa-review` skill's only ingestion path, since
    // `scan --cs-file` carries the control structure alone.
    // `stpa list-ucas` is an earlier change.
    /// STPA-inspired safety analysis. `stpa submit --file` ingests the
    /// losses, UCAs, loss scenarios and control-structure model produced by
    /// the `stpa-review` skill. `stpa list-ucas` reads the UCA store back,
    /// including the design-review UCAs that never become risks and so never
    /// show up in `risk list`.
    ///
    /// Revelara's analysis is STPA-inspired (adapted from Systems-Theoretic
    /// Process Analysis, Leveson & Thomas, MIT). Findings are candidates for
    /// engineer review, not a substitute for expert hazard analysis of
    /// safety-critical systems.
    Stpa {
        #[command(subcommand)]
        cmd: rvl_data::stpa::StpaCmd,
    },
    // rvl-cli spells this as a SUBCOMMAND (`rvl version`) and has no
    // `--version` flag; this binary accepts both, so a script written against
    // either spelling keeps working (item 3).
    /// Print the version. Same output as `rvl --version`.
    Version,
    /// Generate shell completion scripts (bash, zsh, fish).
    /// Bash/zsh: eval "$(rvl completion bash)" in your rc file.
    /// Fish: rvl completion fish > ~/.config/fish/completions/rvl.fish
    Completion {
        /// Shell to generate a completion script for.
        #[arg(value_enum)]
        shell: CompletionShell,
    },
}

/// The shells `rvl completion` supports (rvl-cli parity: bash, zsh, fish).
/// A deliberate subset of `clap_complete::Shell` so `--help` and error
/// messages advertise exactly what rvl-cli does.
#[derive(Clone, Copy, clap::ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

impl From<CompletionShell> for clap_complete::Shell {
    fn from(s: CompletionShell) -> Self {
        match s {
            CompletionShell::Bash => clap_complete::Shell::Bash,
            CompletionShell::Zsh => clap_complete::Shell::Zsh,
            CompletionShell::Fish => clap_complete::Shell::Fish,
        }
    }
}

/// The `scan --agent` compatibility notice. One line, stderr, then the
/// deterministic scan proceeds. Extended per an earlier change with the consented
/// hook-adjudication pointer, and per an earlier change with the `--blend` one.
fn agent_alias_notice() {
    eprintln!(
        "note: --agent is a deprecated rvl-cli compatibility alias; {BIN} runs its \
         deterministic scan (no model calls) — drop --agent. To blend in your own \
         agent on a manual scan, run '{BIN} scan --blend'. For consented agent \
         adjudication of undecided sites on git hooks, opt in via scanner.use_agent + \
         scanner.agent_hooks in .revelara.yaml and run '{BIN} scan --incremental \
         --hook <pre-commit|pre-push>'; see '{BIN} skills' for the agent-side \
         workflow surface"
    );
}

#[derive(Subcommand)]
enum SkillsCmd {
    /// Install skills into a harness. With no name, installs into every
    /// detected harness (Claude Code first).
    Install {
        /// Harness name: claude, codex, gemini, cursor, copilot, windsurf.
        harness: Option<String>,
        /// Stage files but do not run the harness's plugin registration
        /// commands (Claude Code); they are printed for manual use instead.
        #[arg(long)]
        no_register: bool,
    },
    /// Update installed skills to the served version. With no name, updates
    /// every harness recorded by a previous install.
    Update {
        /// Harness name; defaults to everything previously installed.
        harness: Option<String>,
        /// Stage files but do not run registration commands (Claude Code).
        #[arg(long)]
        no_register: bool,
    },
    /// Show installed, cached, and served skill versions (drift report).
    Status,
}

/// `rvl plugin`: the rvl-cli `rvl plugin` parity surface. Install and
/// update DELEGATE to the skills machinery (same download/verify/cache
/// engine as `rvl skills`); list/remove/editors/agents are machinery
/// capabilities exposed under the names rvl-cli users know.
#[derive(Subcommand)]
enum PluginCmd {
    /// Install the plugin content for a harness. With no name, installs
    /// into every detected harness (same engine as `rvl skills install`).
    Install {
        /// Harness name; `plugin editors` lists every supported target.
        harness: Option<String>,
        /// Stage files but do not run the harness's plugin registration
        /// commands (Claude Code); they are printed for manual use instead.
        #[arg(long)]
        no_register: bool,
        /// Install into THIS REPOSITORY instead of your home directory
        /// (`<repo>/.cursor`, `<repo>/.agents/skills`, ...), so the skills
        /// can be committed and every contributor gets them. Harnesses
        /// whose install is user-level (Claude Code) refuse it.
        #[arg(long)]
        project: bool,
        /// rvl-cli COMPATIBILITY ALIAS: this binary spells "every harness"
        /// as OMITTING the harness name, so `--all` is exactly the default
        /// and is accepted rather than rejected.
        // an earlier change.
        #[arg(long)]
        all: bool,
        /// Skip writing the managed AGENTS.md/CLAUDE.md blocks into the
        /// current git repository.
        #[arg(long)]
        no_context_files: bool,
    },
    /// Update installed plugin content to the served version (install and
    /// update are the same operation, mirroring `rvl plugin update`).
    Update {
        /// Harness name; defaults to everything previously installed.
        harness: Option<String>,
        /// Stage files but do not run registration commands (Claude Code).
        #[arg(long)]
        no_register: bool,
        /// rvl-cli COMPATIBILITY ALIAS for the default "every installed
        /// harness" sweep.
        // an earlier change.
        #[arg(long)]
        all: bool,
        /// Skip writing the managed AGENTS.md/CLAUDE.md blocks into the
        /// current git repository.
        #[arg(long)]
        no_context_files: bool,
    },
    /// List installed plugin content with versions and update availability.
    List,
    /// Remove installed plugin content for a harness. Deletes exactly the
    /// files the install placed (never the editor's own configuration).
    Remove {
        /// Harness name to remove.
        harness: String,
        /// Skip the confirmation prompt.
        #[arg(long, short = 'y')]
        yes: bool,
        /// Remove the PROJECT-LOCAL install from this repository instead of
        /// the one in your home directory.
        #[arg(long)]
        project: bool,
    },
    /// List the supported editor targets served by the Revelara API
    /// (GET /api/v1/plugin/editors), with a built-in fallback offline.
    Editors,
    /// List installed agent lenses. `--json` output is the contract the
    /// scan skill parses: {"agents":[{"id":"...","description":"..."}]}.
    Agents {
        /// Harness whose installed agents to list.
        #[arg(long, default_value = "claude")]
        editor: String,
        /// Alias for --format=json (rvl-cli back-compat).
        #[arg(long)]
        json: bool,
        /// Output format: table (default) or json.
        #[arg(long)]
        format: Option<String>,
    },
}

#[derive(Subcommand)]
enum IndexCmd {
    /// Build the index. Explicit and off the hook path: a cold full load is
    /// never paid during a commit. With --retrieved, loads a prebuilt packet
    /// stream; without, runs the language helpers over the repo itself.
    Init {
        /// Repository root to index (defaults to the current directory).
        path: Option<PathBuf>,
        #[arg(long)]
        retrieved: Option<PathBuf>,
    },
    /// Re-index. What a post-commit hook invokes: live mode (no --retrieved)
    /// hash-gates the sources and re-retrieves only what changed.
    Reindex {
        /// Repository root to re-index (defaults to the current directory).
        path: Option<PathBuf>,
        #[arg(long)]
        retrieved: Option<PathBuf>,
        /// Comma-separated repo-relative files to consider (defaults to every
        /// supported source file under the root).
        #[arg(long)]
        files: Option<String>,
        /// Spawn the reindex detached and return immediately, so a commit
        /// hook never waits on the warm.
        #[arg(long)]
        detach: bool,
    },
    /// Show how many files are indexed.
    Status,
}

#[derive(Subcommand)]
enum ModelCmd {
    /// Download the published model bundle, verify its signature and every
    /// file's sha256, and cache it (needs an API key; RVL_OFFLINE=1 keeps the
    /// cached bundle).
    Sync,
}

#[derive(Subcommand)]
enum CacheCmd {
    /// Air-gapped import of a signed spec-cache artifact (same verification
    /// as sync; there is no bypass).
    Import {
        /// The artifact file (signed envelope JSON).
        artifact: PathBuf,
        /// Detached signature; defaults to <artifact>.sig.
        #[arg(long)]
        sig: Option<PathBuf>,
    },
    /// Show installed cache versions and staleness.
    Status,
    /// List every config key the retrievers emit and where it stands against
    /// the installed specs: specced, awaiting a spec, or vocabulary only.
    Keys {
        /// Emit the report as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// All runtime configuration, resolved once. `base_url` and `org_key` come
/// from `rvl_data::config::resolve`, the one reader of the config file and
/// the `RVL_*` overrides, so `--context` reaches every command. The signing
/// keyset is deliberately NOT here: pinned keys are compiled in, and a
/// configurable keyset would be the verification bypass the distribution
/// contract forbids.
struct Config {
    cache_dir: PathBuf,
    index_dir: PathBuf,
    offline: bool,
    base_url: String,
    org_key: String,
}

impl Config {
    fn from_env() -> anyhow::Result<Self> {
        let cache_dir = std::env::var_os("RVL_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_default();
                home.join(".revelara").join("cache").join("specs")
            });
        let index_dir = std::env::var_os("RVL_INDEX_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_default();
                home.join(".revelara").join("cache").join("index")
            });

        let resolved = rvl_data::config::resolve().map_err(anyhow::Error::msg)?;
        Ok(Self {
            cache_dir,
            index_dir,
            offline: offline_from_env(std::env::var("RVL_OFFLINE").ok().as_deref()),
            base_url: resolved.cfg.api_url,
            org_key: resolved.cfg.api_key,
        })
    }
}

/// CLI-only exit mapping: an EXPLICIT `rvl sync` exits nonzero when the
/// refresh didn't happen, because the user asked for it and scripts need the
/// signal. Scan-path sync must consume `SyncOutcome` directly and never call
/// this — "sync never fails a scan" is the library's contract, not this one.
fn report(outcome: &SyncOutcome) -> ExitCode {
    match outcome {
        SyncOutcome::Offline => {
            println!("offline (RVL_OFFLINE=1): no fetch attempted");
            ExitCode::SUCCESS
        }
        SyncOutcome::UpToDate => {
            println!("spec cache is up to date");
            ExitCode::SUCCESS
        }
        SyncOutcome::Installed { content_version } => {
            println!("installed spec cache {content_version}");
            ExitCode::SUCCESS
        }
        SyncOutcome::SchemaTooNew { hint } => {
            println!("{hint}");
            ExitCode::SUCCESS
        }
        SyncOutcome::Rejected { reason } => {
            eprintln!("rejected: {reason} (artifact quarantined; continuing on last-good)");
            ExitCode::FAILURE
        }
        SyncOutcome::FetchFailed { reason } => {
            eprintln!("fetch failed: {reason} (continuing on the installed cache)");
            ExitCode::FAILURE
        }
        SyncOutcome::NotPublished { url } => {
            eprintln!("{}", rvl_cache::not_published_message(url));
            ExitCode::FAILURE
        }
        SyncOutcome::InstallFailed { reason } => {
            eprintln!(
                "install failed: {reason} (a verified cache survives in current or \
                 last-good; run '{BIN} cache status' to see which)"
            );
            ExitCode::FAILURE
        }
    }
}

/// The client type a finding names: the last segment of its package path,
/// except that a Go major-version suffix (`/v2`, `/v5`) names the module
/// before it, so `example.com/acme/sqlkit/v5.Tx` reads as `sqlkit.Tx`.
fn short_client_type(client_type: &str) -> String {
    let mut segments = client_type.rsplit('/');
    let last = segments.next().unwrap_or(client_type);
    let is_major_suffix = |s: &str| {
        s.strip_prefix('v')
            .filter(|d| d.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|d| d.parse::<u64>().ok())
            .is_some_and(|n| n >= 2)
    };
    match (last.split_once('.'), segments.next()) {
        (Some((pkg, ty)), Some(parent)) if is_major_suffix(pkg) => format!("{parent}.{ty}"),
        _ => last.to_string(),
    }
}

/// Map triaged items to renderable findings. Incident-linkage fields
/// (counts, control) are not yet populated — they arrive from the corpus/
/// judgment layer — so they default to empty and the ladder degrades to
/// severity + coverage until that data flows.
///
/// `locked` gives the version of the scanned repository a per-version
/// default is applied at, the same lookup the verdicts were judged with.
fn triage_to_findings(
    items: &[rvl_triage::TriagedItem],
    specs: Option<&rvl_spec::SpecCache>,
    locked: &Locked,
) -> Vec<render::Finding> {
    items
        .iter()
        .map(|it| {
            let ck = &it.class;
            let site = it
                .example_sites
                .first()
                .cloned()
                .unwrap_or_else(|| format!("{} sites", it.site_count));
            // A class with no located site (a repo-wide emission gap) is one
            // row at its one descriptive site.
            let sites = if it.sites.is_empty() {
                vec![site.clone()]
            } else {
                it.sites.clone()
            };
            // The id must be unique per rendered class. ClassKey distinguishes
            // by reason too (e.g. "no bound anywhere" vs "only phase bounds"),
            // so the reason belongs in the id key or distinct classes collide.
            let key = format!(
                "{}.{}:{}:{}",
                ck.client_type, ck.method, ck.scope, ck.reason
            );
            let short = short_client_type(&ck.client_type);
            render::Finding {
                id: render::finding_id(&key),
                site,
                // What the LIBRARY does with no explicit bound is spec
                // knowledge, so the sentence is derived from the spec rather
                // than asserted. No spec, or a spec that never
                // declared it, leaves it Unknown and the wording stops at what
                // the search actually verified.
                description: render::humanize_bound_reason(
                    &short,
                    &ck.method,
                    &ck.reason,
                    library_default(
                        specs.and_then(|c| {
                            // The engine's order: framework type, then client type.
                            [&ck.framework_type, &ck.client_type]
                                .into_iter()
                                .filter(|t| !t.is_empty())
                                .find_map(|t| c.api(&(t.clone(), ck.method.clone())))
                        }),
                        it.sites.first().or(it.example_sites.first()),
                        locked,
                    ),
                ),
                disposition: it.disposition.clone(),
                severity: it.severity.clone(),
                incident_count: 0,
                critical_count: 0,
                control: it.control.clone(),
                fix: it.fix.clone(),
                site_count: it.site_count,
                example_sites: it.example_sites.clone(),
                sites,
                // The waiver key: the readable class key `client_type.method`.
                // Matched against `.revelara.yaml` waivers; written by suppress.
                class_rule: format!("{}.{}", ck.client_type, ck.method),
                suppressed: false,
                gate_exempt: it.gate_exempt,
                factors: Vec::new(),
                shadow_severity: it.shadow_severity.clone(),
                provenance: it.provenance.clone(),
                detail: String::new(),
            }
        })
        .collect()
}

/// The versions the scanned repository locks, read from its lockfiles at
/// most once per scan, and only when a spec measures its default per version.
struct Locked<'a> {
    root: Option<&'a std::path::Path>,
    versions: std::cell::OnceCell<rvl_config::locked_versions::LockedVersions>,
}

impl<'a> Locked<'a> {
    fn new(root: Option<&'a std::path::Path>) -> Self {
        Locked {
            root,
            versions: std::cell::OnceCell::new(),
        }
    }

    /// The default of `spec` at the version the repository locks for the
    /// language of `site`, a source file. Both the verdict and the finding
    /// text read it, so they cannot disagree. `None` when the spec measures
    /// its default for no version.
    fn default_for(
        &self,
        spec: &rvl_spec::ApiSpec,
        site: &str,
    ) -> Option<rvl_spec::VersionedDefault> {
        use rvl_config::locked_versions::{Ecosystem, LockedVersions};
        let ecosystem = Ecosystem::of_path(site);
        spec.default_for(|package| match (ecosystem, self.root) {
            (Some(eco), Some(root)) => self
                .versions
                .get_or_init(|| LockedVersions::read(root))
                .get(eco, package),
            _ => rvl_spec::LockedVersion::Unknown,
        })
    }
}

/// What the finding of a class may say about the library's own default.
///
/// A spec that measures its default per package version is applied only at
/// the version the repository locks, read from the lockfiles of the site's
/// language; any other outcome is not measured, and never another version's
/// value. A spec without per-version entries (every spec of a schema 1 cache)
/// gives its unversioned default as before.
fn library_default(
    spec: Option<&rvl_spec::ApiSpec>,
    site: Option<&String>,
    locked: &Locked,
) -> render::LibraryDefault {
    use rvl_spec::VersionedDefault;
    let Some(spec) = spec else {
        return rvl_spec::DefaultBound::Unknown.into();
    };
    match locked.default_for(spec, site.map_or("", String::as_str)) {
        None => spec.default_bound.into(),
        Some(VersionedDefault::Measured { bound, .. }) => bound.into(),
        Some(VersionedDefault::NotMeasured { package, locked }) => {
            render::LibraryDefault::NotMeasured { package, locked }
        }
    }
}

/// Stamp each ladder finding with its control's causal factor codes from the
/// spec cache. One pass over the assembled ladder, so every lane's rows get
/// them the same way. A finding with no control, or a cache without the
/// `control_factors` section, keeps an empty list.
fn stamp_factors(findings: &mut [render::Finding], specs: Option<&rvl_spec::SpecCache>) {
    let Some(specs) = specs else { return };
    for f in findings.iter_mut().filter(|f| !f.control.is_empty()) {
        f.factors = specs.control_factors(&f.control).to_vec();
    }
}

// --- G7 repo-structure lane ---

/// Map repo-structure control verdicts into ladder findings. Only violations
/// surface (satisfies/abstain outcomes stay in the facts record); every one
/// renders ADVISORY — a structural shape never blocks a commit. The waiver
/// key is `repo_structure.RC-XXX`, so `rvl suppress` and `.revelara.yaml`
/// waivers work on these like any other finding.
fn structure_to_findings(findings: &[rvl_structure::StructureFinding]) -> Vec<render::Finding> {
    findings
        .iter()
        .filter(|f| f.verdict == rvl_core::Verdict::Violates)
        .map(|f| {
            let class_rule = format!("repo_structure.{}", f.control);
            let site = f.evidence.first().cloned().unwrap_or_else(|| "repo".into());
            render::Finding {
                id: render::finding_id(&class_rule),
                site: site.clone(),
                description: format!("{} \u{2014} {}", f.control_name, f.reason),
                // "surface" + medium/low severity + zero incident counts is
                // exactly the Advisory cell of render::classify. Structure
                // verdicts are judged by the evaluator itself, so they are
                // not "unjudged" (which would print "severity unrated").
                disposition: "surface".into(),
                severity: f.severity.to_string(),
                incident_count: 0,
                critical_count: 0,
                control: f.control.to_string(),
                fix: f.fix.clone(),
                site_count: f.evidence.len().max(1),
                example_sites: f.evidence.clone(),
                sites: if f.evidence.is_empty() {
                    vec![site.clone()]
                } else {
                    f.evidence.clone()
                },
                class_rule,
                suppressed: false,
                gate_exempt: false,
                factors: Vec::new(),
                shadow_severity: String::new(),
                provenance: Default::default(),
                detail: f.detail.clone(),
            }
        })
        .collect()
}

/// What the repo-structure lane produced for one scan: the ladder rows
/// (violations only) and the `--out` eval rows (every control's verdict).
#[derive(Default)]
struct StructureLane {
    ladder: Vec<render::Finding>,
    rows: Vec<out_doc::OutSite>,
}

/// Run this scan's repo-structure lane. Live scans inventory the tree
/// directly; a `--retrieved` scan has no tree, so the facts come from the
/// `repo_structure` record riding the prebuilt stream (absent record = no
/// facts = no findings and no rows, honestly).
fn resolve_structure_lane(retrieved: Option<&Path>, stream: &str, path: &Path) -> StructureLane {
    let facts = if retrieved.is_some() {
        rvl_structure::parse_record(stream)
    } else {
        Some(rvl_structure::retrieve(path, &snapshot_name(path)))
    };
    let Some(facts) = facts else {
        return StructureLane::default();
    };
    let verdicts = rvl_structure::evaluate(&facts, &rvl_cache::today_utc());
    StructureLane {
        ladder: structure_to_findings(&verdicts),
        rows: verdicts
            .iter()
            .map(|f| out_doc::OutSite {
                site_id: out_doc::STRUCTURE_SITE_ID.to_string(),
                snapshot_id: facts.snapshot_id.clone(),
                verdict: f.verdict.as_str().to_string(),
                reason: f.reason.clone(),
                class: format!("repo_structure.{}", f.control),
                scope: None,
            })
            .collect(),
    }
}

/// The ladder findings alone, for `explain`/`suppress`, which resolve an id
/// against a fresh scan and never write an `--out` document.
fn resolve_structure_findings(
    retrieved: Option<&Path>,
    stream: &str,
    path: &Path,
) -> Vec<render::Finding> {
    resolve_structure_lane(retrieved, stream, path).ladder
}

// --- G2 server-entry lane ---

/// Map server-entry control verdicts into ladder findings. Only violations
/// surface (satisfies/abstain outcomes stay in the lane's record); every one
/// renders ADVISORY — a missing health endpoint or rate limiter is real
/// exposure but not a commit-blocker, and limiting may live at a gateway the
/// scanner cannot see. The waiver key is `server_entry.RC-XXX`, so
/// `rvl suppress` and `.revelara.yaml` waivers work on these like any
/// other finding.
///
/// The liveness-probe join rides the same seam: `probes` are the
/// liveness `httpGet` paths the config lane read from this repository's
/// manifests, joined here to the lane's route inventory.
fn server_to_findings(
    server: &ServerLane,
    probes: &[rvl_propagate::probe_handler::LivenessProbe],
) -> Vec<render::Finding> {
    server
        .findings
        .iter()
        .filter(|f| f.verdict == rvl_core::Verdict::Violates)
        .map(|f| {
            let class_rule = format!("server_entry.{}", f.control);
            let site = f
                .evidence
                .first()
                .cloned()
                .unwrap_or_else(|| "server".into());
            render::Finding {
                id: render::finding_id(&class_rule),
                site: site.clone(),
                description: format!("{} \u{2014} {}", f.control_name, f.reason),
                // "surface" + medium severity + zero incident counts is the
                // Advisory cell of render::classify, same as the structure
                // lane: judged by the evaluator, so never "unjudged".
                disposition: "surface".into(),
                severity: f.severity.to_string(),
                incident_count: 0,
                critical_count: 0,
                control: f.control.to_string(),
                fix: f.fix.clone(),
                site_count: f.evidence.len().max(1),
                example_sites: f.evidence.clone(),
                sites: if f.evidence.is_empty() {
                    vec![site.clone()]
                } else {
                    f.evidence.clone()
                },
                class_rule,
                suppressed: false,
                gate_exempt: false,
                factors: Vec::new(),
                shadow_severity: String::new(),
                provenance: Default::default(),
                detail: String::new(),
            }
        })
        .chain(liveness_handler_finding(&server.routes, probes))
        .collect()
}

/// What the G2 server-entry lane hands back: its control findings, and the
/// route inventory the liveness-probe join reads once the config lane has
/// run.
struct ServerLane {
    findings: Vec<rvl_propagate::server_entry::ServerEntryFinding>,
    routes: Vec<rvl_propagate::probe_handler::RouteHandler>,
}

/// The ladder row for liveness probes whose handler calls a dependency: one
/// class for the repository, however many probes and handlers repeat it.
/// Only a resolved join surfaces; every abstention stays out of the ladder.
/// ADVISORY like the rest of the lane, and waivable under
/// `server_entry.liveness-probe-handler-io`.
fn liveness_handler_finding(
    routes: &[rvl_propagate::probe_handler::RouteHandler],
    probes: &[rvl_propagate::probe_handler::LivenessProbe],
) -> Option<render::Finding> {
    use rvl_propagate::probe_handler;
    let class = probe_handler::class_of(&probe_handler::join(probes, routes))?;
    let site = class.sites.first().cloned().unwrap_or_default();
    Some(render::Finding {
        id: render::finding_id(probe_handler::CLASS_RULE),
        sites: if class.sites.is_empty() {
            vec![site.clone()]
        } else {
            class.sites.clone()
        },
        site,
        description: class.description,
        disposition: "surface".into(),
        severity: probe_handler::SEVERITY.into(),
        incident_count: 0,
        critical_count: 0,
        control: probe_handler::CONTROL.into(),
        fix: probe_handler::FIX.into(),
        site_count: class.sites.len(),
        example_sites: class.sites.into_iter().take(3).collect(),
        class_rule: probe_handler::CLASS_RULE.into(),
        suppressed: false,
        gate_exempt: false,
        factors: Vec::new(),
        shadow_severity: String::new(),
        provenance: Default::default(),
        detail: String::new(),
    })
}

// --- single-command scan: language detection + helper orchestration ---
//
// Today a scan can be handed a prebuilt packet stream with `--retrieved`. When
// it is omitted, rvl discovers and runs the language retriever helper over
// the target itself and feeds the packets into the same pipeline. Helper
// PACKAGING. A fresh `brew install rvl` used to deliver the
// binary and NONE of the seven helpers, so the first scan of any real repo
// hard-failed. Each helper now ships by the cheapest route its nature allows:
//
//   pyindex.py / tsindex.js / javaindex.java   embedded in this binary and
//       extracted to ~/.revelara/helpers/<version>/ on first use. They are
//       platform-independent text, so one build carries them everywhere.
//   cindex / rustindex                          bin targets of THIS package
//       (src/bin/), so dist packs them into the same release archive as rvl
//       (`binaries` in Cargo.toml). Their crates are libraries; see the
//       RELEASE PACKAGING note in Cargo.toml for why the bins live here.
//   goindex                                     built per target by release CI
//       and packed into the archive alongside the binary.
//   csindex                                     NOT carried: it needs ~9 MB of
//       Roslyn assemblies. Built by the user into ~/.revelara/helpers/csindex,
//       which resolution searches, so the build IS the install.
//
// Discovery order: env override, adjacent to the rvl binary (or the
// packaged share dir next to it), the extracted copy, the canonical helper
// dir, then PATH.

/// A source language rvl knows how to retrieve packets for. `Ord` (variant
/// order Go < Python < Rust < TypeScript < CSharp < Java < C/C++) makes it a
/// stable `BTreeMap` key, so a multi-language incremental retrieval runs
/// helpers in the same
/// deterministic order the single-command path documents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Lang {
    Go,
    Python,
    Rust,
    TypeScript,
    CSharp,
    Java,
    /// One retriever for both C and C++ (cindex): the compile
    /// db, not the extension, decides how a TU parses.
    CCpp,
}

impl Lang {
    /// The retriever helper's base name.
    fn helper_base(self) -> &'static str {
        match self {
            Lang::Go => "goindex",
            Lang::Python => "pyindex",
            Lang::Rust => "rustindex",
            Lang::TypeScript => "tsindex",
            Lang::CSharp => "csindex",
            Lang::Java => "javaindex",
            Lang::CCpp => "cindex",
        }
    }
    /// Whether this language's helper reads the source files rvl lists for it
    /// (`--file-list`) instead of walking the root itself. rustindex and
    /// cindex take their files from the cargo workspace and the compile db.
    fn helper_reads_file_list(self) -> bool {
        matches!(
            self,
            Lang::Go | Lang::Python | Lang::TypeScript | Lang::Java | Lang::CSharp
        )
    }
    /// The env var that overrides helper discovery for this language.
    fn env_override(self) -> &'static str {
        match self {
            Lang::Go => "RVL_GOINDEX",
            Lang::Python => "RVL_PYINDEX",
            Lang::Rust => "RVL_RUSTINDEX",
            Lang::TypeScript => "RVL_TSINDEX",
            Lang::CSharp => "RVL_CSINDEX",
            Lang::Java => "RVL_JAVAINDEX",
            Lang::CCpp => "RVL_CINDEX",
        }
    }
}

impl std::fmt::Display for Lang {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Lang::Go => "Go",
            Lang::Python => "Python",
            Lang::Rust => "Rust",
            Lang::TypeScript => "TypeScript",
            Lang::CSharp => "C#",
            Lang::Java => "Java",
            Lang::CCpp => "C/C++",
        })
    }
}

/// How a resolved helper is invoked. A Go helper (or a pyindex/tsindex/
/// javaindex executable on PATH) runs directly; a pyindex `.py` script runs
/// under `python3`, a tsindex `.js` script runs under `node`, a javaindex
/// `.java` source file runs under `java` (JEP 330 source-file mode: in-memory
/// compile, no packaging step, JDK 11+), and a csindex `.dll` (a
/// framework-dependent .NET build) runs under `dotnet`. A csindex published
/// with an apphost is a plain executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HelperKind {
    Executable,
    PyScript,
    NodeScript,
    DotnetAssembly,
    JavaSource,
}

/// A helper located on disk, ready to be turned into a command.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedHelper {
    path: PathBuf,
    kind: HelperKind,
    /// Where resolution found it: "env:<VAR>", "bundled", or "PATH". Printed
    /// with the coverage block: a stale helper shadowing via PATH
    /// is invisible in every other line of output.
    source: String,
}

/// A TypeScript declaration file (`*.d.ts`) is types-only, not scannable source.
/// Its extension is still `ts`, so it must be filtered by name, not extension.
fn is_declaration_ts(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".d.ts"))
}

/// Whether the root directory itself carries a C# project marker (`*.csproj`
/// or `*.sln`). Unlike `go.mod`/`tsconfig.json` the marker's NAME varies per
/// project, so this is a single non-recursive `read_dir` over root, not a
/// fixed-name `is_file` probe.
fn has_csharp_marker(root: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    entries.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x == "csproj" || x == "sln")
    })
}

/// Detect which supported languages have source under `root`. Pure and
/// bounded: marker files (`go.mod`, `pyproject.toml`, `setup.py`,
/// `Cargo.toml`, `tsconfig.json`, a root `*.csproj`/`*.sln`, `pom.xml`,
/// `build.gradle`, `build.gradle.kts`, `compile_commands.json`)
/// short-circuit, otherwise a walk that skips vendored/build dirs looks for
/// `*.go` / `*.py` / `*.rs` / `*.ts`|`*.tsx` (never `*.d.ts`) / `*.cs` /
/// `*.java` / `*.c`|`*.cc`|`*.cpp`|`*.cxx`. Order is stable (Go, Python,
/// Rust, TypeScript, C#, Java, C/C++) so a multi-language repo runs its
/// helpers in a deterministic order.
/// Source extensions rvl has NO retriever for, mapped to a display name.
///
/// The third state: a repository can carry a language nothing
/// here can read, and before this it was reported as nothing at all --
/// indistinguishable from a language that was scanned and came back clean. The
/// list is short and holds only what is unambiguous; an extension shared with
/// something else would turn a clean report into a false alarm.
const UNSUPPORTED_SOURCE_EXTS: &[(&str, &str)] = &[
    ("rb", "Ruby"),
    ("php", "PHP"),
    ("ex", "Elixir"),
    ("exs", "Elixir"),
    ("scala", "Scala"),
    ("swift", "Swift"),
    ("kt", "Kotlin"),
    ("kts", "Kotlin"),
    ("dart", "Dart"),
    ("lua", "Lua"),
    ("pl", "Perl"),
    ("erl", "Erlang"),
    ("hs", "Haskell"),
    ("clj", "Clojure"),
];

/// Count files whose extension names a language with no retriever, so the scan
/// can say "seen, and nothing here reads it" instead of staying silent.
///
/// Bounded exactly like `walk_for_sources`: the same shared walk, and it stops
/// counting a language at a cap because the number only has to establish
/// PRESENCE and prevalence, never precision.
fn detect_unsupported(root: &Path) -> Vec<(String, usize)> {
    const CAP: usize = 5000;
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    for path in rvl_core::walk::walker(root).files() {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if let Some((_, disp)) = UNSUPPORTED_SOURCE_EXTS.iter().find(|(e, _)| *e == ext) {
                let c = counts.entry(*disp).or_insert(0);
                if *c < CAP {
                    *c += 1;
                }
            }
        }
    }
    counts
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

fn detect_languages(root: &Path) -> Vec<Lang> {
    let mut go = root.join("go.mod").is_file();
    let mut py = root.join("pyproject.toml").is_file() || root.join("setup.py").is_file();
    let mut rs = root.join("Cargo.toml").is_file();
    // package.json counts as a marker too: a Node project without a tsconfig
    // is the ordinary JavaScript case.
    let mut ts = root.join("tsconfig.json").is_file() || root.join("package.json").is_file();
    let mut cs = has_csharp_marker(root);
    let mut java = root.join("pom.xml").is_file()
        || root.join("build.gradle").is_file()
        || root.join("build.gradle.kts").is_file();
    // The compile db is the C/C++ marker (and the retrieval tier gate); bare
    // sources without one still detect via the walk and ride the allowlist
    // fallback tier.
    let mut cc = root.join("compile_commands.json").is_file()
        || root.join("build").join("compile_commands.json").is_file();
    if !(go && py && rs && ts && cs && java && cc) {
        walk_for_sources(
            root, &mut go, &mut py, &mut rs, &mut ts, &mut cs, &mut java, &mut cc,
        );
    }
    let mut out = Vec::new();
    if go {
        out.push(Lang::Go);
    }
    if py {
        out.push(Lang::Python);
    }
    if rs {
        out.push(Lang::Rust);
    }
    if ts {
        out.push(Lang::TypeScript);
    }
    if cs {
        out.push(Lang::CSharp);
    }
    if java {
        out.push(Lang::Java);
    }
    if cc {
        out.push(Lang::CCpp);
    }
    out
}

/// Bounded directory walk: sets `go`/`py`/`rs`/`ts`/`cs`/`java`/`cc` when a
/// matching source file is seen, and stops early once all are found. The
/// shared walk ([`rvl_core::walk`]) skips gitignored, vendored and build
/// trees, so a big checkout does not turn detection into a full-tree crawl.
#[allow(clippy::too_many_arguments)]
fn walk_for_sources(
    root: &Path,
    go: &mut bool,
    py: &mut bool,
    rs: &mut bool,
    ts: &mut bool,
    cs: &mut bool,
    java: &mut bool,
    cc: &mut bool,
) {
    for path in rvl_core::walk::walker(root).files() {
        if *go && *py && *rs && *ts && *cs && *java && *cc {
            return;
        }
        match path.extension().and_then(|e| e.to_str()) {
            Some("go") => *go = true,
            Some("py") => *py = true,
            Some("rs") => *rs = true,
            // JavaScript detects the same lane as TypeScript:
            // tsindex reads both, and excluding .js here
            // meant a plain-JS backend was never even offered to it.
            Some("ts" | "tsx") if !is_declaration_ts(&path) => *ts = true,
            Some("js" | "jsx" | "mjs" | "cjs") => *ts = true,
            Some("cs" | "csproj" | "sln") => *cs = true,
            Some("java") => *java = true,
            Some("c" | "cc" | "cpp" | "cxx") => *cc = true,
            _ => {}
        }
    }
}

/// Source extensions for a language, for the incidental-language check.
/// Marker files (.csproj, pom.xml) are NOT here — only actual source.
fn language_source_exts(lang: Lang) -> &'static [&'static str] {
    match lang {
        Lang::Go => &["go"],
        Lang::Python => &["py"],
        Lang::Rust => &["rs"],
        Lang::TypeScript => &["ts", "tsx", "js", "jsx", "mjs", "cjs"],
        Lang::CSharp => &["cs"],
        Lang::Java => &["java"],
        Lang::CCpp => &["c", "cc", "cpp", "cxx", "h", "hpp"],
    }
}

/// True when a language appears in the repo ONLY as non-production material —
/// every source file classifies non-runtime (testdata/fixtures/examples via
/// rvl-core::scope_of), or there is no real source at all (a lone marker like
/// a stray .csproj). A language with even one production-scope file is NOT
/// incidental — a helper we cannot run for real code must still fail loudly.
fn language_is_incidental(root: &Path, lang: Lang) -> bool {
    let exts = language_source_exts(lang);
    for path in rvl_core::walk::walker(root).files() {
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.contains(&e))
            && rvl_core::scope_of(&repo_relative(root, &path)) == rvl_core::ScopeClass::Runtime
        {
            return false; // a real production file — not incidental
        }
    }
    // No production source found: marker-only, or all non-production.
    true
}

/// The degraded languages that have production sources under `root`, each
/// once, in the order they degraded. A full scan that read the other languages
/// must not call itself clean over these; an incidental language (the same
/// test the missing-helper check uses) does not count.
fn unread_production_langs(root: &Path, degraded: &[LangDegradation]) -> Vec<String> {
    let mut langs: Vec<Lang> = Vec::new();
    for d in degraded {
        if !langs.contains(&d.lang) && !language_is_incidental(root, d.lang) {
            langs.push(d.lang);
        }
    }
    langs.iter().map(Lang::to_string).collect()
}

/// [`unread_production_langs`] for a scan asked about the changed files only:
/// a degraded language counts when one changed production file is its source.
/// A change in Python alone is not marked by a Go helper that failed.
fn unread_changed_langs(
    root: &Path,
    changed: &[String],
    degraded: &[LangDegradation],
) -> Vec<String> {
    let mut langs: Vec<Lang> = Vec::new();
    for d in degraded {
        let exts = language_source_exts(d.lang);
        let touched = changed.iter().map(|f| normalize_rel(f)).any(|rel| {
            Path::new(&rel)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| exts.contains(&e))
                && rvl_core::scope_of(&rel) == rvl_core::ScopeClass::Runtime
                && root.join(&rel).is_file()
        });
        if touched && !langs.contains(&d.lang) {
            langs.push(d.lang);
        }
    }
    langs.iter().map(Lang::to_string).collect()
}

/// The language a file is EVIDENCE for: a source file its helper reads, a
/// C/C++ header, or a project file (the markers `detect_languages` knows).
fn lang_evidenced_by(path: &Path) -> Option<Lang> {
    if let Some(lang) = lang_of_path(path) {
        return Some(lang);
    }
    if is_c_header(path) {
        return Some(Lang::CCpp);
    }
    match path.file_name().and_then(|n| n.to_str())? {
        "go.mod" => Some(Lang::Go),
        "pyproject.toml" => Some(Lang::Python),
        "Cargo.toml" => Some(Lang::Rust),
        "tsconfig.json" | "package.json" => Some(Lang::TypeScript),
        "pom.xml" | "build.gradle" | "build.gradle.kts" => Some(Lang::Java),
        "compile_commands.json" => Some(Lang::CCpp),
        name if name.ends_with(".csproj") || name.ends_with(".sln") => Some(Lang::CSharp),
        _ => None,
    }
}

/// The detected languages that are present ONLY as test material, each with
/// the number of files seen, so the scan can skip them and say so.
///
/// A language is REALLY present when one file that is evidence for it, a
/// source file or a project file, sits outside test-support paths
/// (`rvl_core::scope_of`: tests, testdata, fixtures, examples, docs). One file
/// is enough, and there is no file-count threshold: a count only moves the
/// cliff. A manifest inside a fixture directory is part of the fixture.
///
/// Stricter than [`language_is_incidental`], which also calls dev-only code
/// (`scripts/`, `cmd/`) incidental. That check decides whether a MISSING
/// helper may fail the scan. This one decides whether to read the language at
/// all, so code a developer runs keeps the language present.
///
/// Returns nothing when NO detected language is really present: the test
/// material is then the whole repo, and to skip it would scan nothing.
fn test_material_only_languages(root: &Path, langs: &[Lang]) -> Vec<(Lang, usize)> {
    // Per detected language: (really present, files seen in test material).
    let mut seen: Vec<(bool, usize)> = vec![(false, 0); langs.len()];
    for path in rvl_core::walk::walker(root).files() {
        if seen.iter().all(|(present, _)| *present) {
            return Vec::new();
        }
        let Some(i) = lang_evidenced_by(&path).and_then(|l| langs.iter().position(|x| *x == l))
        else {
            continue;
        };
        if rvl_core::scope_of(&repo_relative(root, &path)) == rvl_core::ScopeClass::TestSupport {
            seen[i].1 += 1;
        } else {
            seen[i].0 = true;
        }
    }
    if !seen.iter().any(|(present, _)| *present) {
        return Vec::new();
    }
    langs
        .iter()
        .zip(seen)
        .filter(|(_, (present, files))| !present && *files > 0)
        .map(|(l, (_, files))| (*l, files))
        .collect()
}

/// Classify a resolved helper path into how it must be invoked. Go, Rust, and
/// C/C++ helpers are always executables (rustindex and cindex are bins of the
/// rvl package, built next to rvl); a Python helper is a `python3` script when
/// it ends in `.py`, a TypeScript helper is a `node` script when it ends in
/// `.js`, a Java helper is a `java` source-file script when it ends in
/// `.java`, a C# helper is a `dotnet` assembly when it ends in `.dll`,
/// otherwise an executable on PATH.
fn classify_helper(lang: Lang, path: &Path, source: &str) -> ResolvedHelper {
    let ext = path.extension().and_then(|e| e.to_str());
    let kind = match lang {
        Lang::Go | Lang::Rust | Lang::CCpp => HelperKind::Executable,
        Lang::Python if ext == Some("py") => HelperKind::PyScript,
        Lang::Python => HelperKind::Executable,
        Lang::TypeScript if ext == Some("js") => HelperKind::NodeScript,
        Lang::TypeScript => HelperKind::Executable,
        Lang::CSharp if ext == Some("dll") => HelperKind::DotnetAssembly,
        Lang::CSharp => HelperKind::Executable,
        Lang::Java if ext == Some("java") => HelperKind::JavaSource,
        Lang::Java => HelperKind::Executable,
    };
    ResolvedHelper {
        path: path.to_path_buf(),
        kind,
        source: source.to_string(),
    }
}

/// First matching file named `name` on `PATH`.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths)
        .map(|dir| dir.join(name))
        .find(|cand| cand.is_file())
}

/// The deliberate escape hatch for a repo that knowingly cannot install a
/// helper. Without one the rule is unusable on a mixed monorepo
/// where one language's toolchain is genuinely unavailable, and an unusable
/// rule gets disabled wholesale rather than scoped.
///
/// An ENV var rather than a silent default: the operator has to say it out
/// loud, and it shows up in the command that ran.
fn allow_missing_helpers() -> bool {
    matches!(
        std::env::var("RVL_ALLOW_MISSING_HELPERS").ok().as_deref(),
        Some("1") | Some("true")
    )
}

/// The script this binary CARRIES for `lang`, when it carries one.
/// The native helpers ride the release archive instead; C# rides neither.
fn embedded_for(lang: Lang) -> Option<&'static embedded_helpers::Embedded> {
    match lang {
        Lang::Python => Some(&embedded_helpers::PYINDEX),
        Lang::TypeScript => Some(&embedded_helpers::TSINDEX),
        Lang::Java => Some(&embedded_helpers::JAVAINDEX),
        Lang::Go | Lang::Rust | Lang::CSharp | Lang::CCpp => None,
    }
}

/// Directories a PACKAGED helper may sit in, given the running binary. The
/// first is the release archive's own layout (everything unpacked side by
/// side); the second is where Homebrew files an archive's non-binary members,
/// `<prefix>/share/rvl`, since `bin.install` only relocates executables and
/// leaves the rest in pkgshare. Without the second entry a `brew install` would
/// carry goindex in the bottle and still not find it.
fn packaged_helper_dirs(exe_dir: &Path) -> Vec<PathBuf> {
    let mut dirs = vec![exe_dir.to_path_buf()];
    if let Some(prefix) = exe_dir.parent() {
        dirs.push(prefix.join("share").join("rvl"));
    }
    dirs
}

/// What a reader should DO when `lang` has no retriever: the specific install,
/// and the one command that performs it. Generic advice ("install the helper")
/// is what this change exists to delete.
///
/// Every command here writes into a location `resolve_helper` already searches,
/// so nothing in this text asks for a follow-up step. A hint that ends in "now
/// export VAR=<the path you just typed>" is a hint that stopped one move short.
fn missing_helper_hint(lang: Lang) -> String {
    let env = lang.env_override();
    match lang {
        // Built per target by release CI and packed next to the binary, so its
        // absence means a source build or a hand-assembled install.
        Lang::Go => format!(
            "goindex ships next to the {BIN} binary; if you built from source run `make helpers`, \
             or build it once with `go build -C helpers/goindex -o ~/.revelara/helpers/goindex .` \
             (needs Go 1.21+), where {BIN} finds it with no further setup",
        ),
        Lang::Rust | Lang::CCpp => format!(
            "{base} ships next to the {BIN} binary in the release archive; if you built from \
             source run `cargo build --release -p {base}` and copy it to \
             ~/.revelara/helpers/{base}, where {BIN} finds it with no further setup",
            base = lang.helper_base(),
        ),
        // The one helper deliberately NOT carried: the .NET assembly itself is
        // ~39 KB but drags ~9 MB of Microsoft.CodeAnalysis (Roslyn) with it,
        // which is more than the rest of the release archive combined. The
        // -o directory is the per-helper canonical dir, so the build IS the
        // install: `install_dirs` looks inside it for csindex.dll.
        Lang::CSharp => format!(
            "csindex is not bundled (it needs ~9 MB of Roslyn assemblies). Install a .NET 8 SDK, \
             then from a clone of https://github.com/revelara-ai/rvl-cli run one command: \
             `dotnet build helpers/csindex -c Release -o ~/.revelara/helpers/csindex` \
             — {BIN} finds it there with no further setup",
        ),
        // Embedded — reaching this arm means extraction itself failed.
        Lang::Python | Lang::TypeScript | Lang::Java => format!(
            "{base} is carried inside the {BIN} binary but could not be written out; set \
             {dir} to a writable directory, or set {env} to a {base} you installed yourself",
            base = lang.helper_base(),
            dir = embedded_helpers::HELPER_DIR_ENV,
        ),
    }
}

/// What to install when the program a helper runs under is absent: the
/// interpreter for a scripted helper, the helper itself for a native one.
fn runtime_install_hint(lang: Lang, kind: HelperKind) -> String {
    match kind {
        HelperKind::PyScript => {
            "install Python 3 (`python3`) with your system package manager".to_string()
        }
        HelperKind::NodeScript => {
            "install Node.js (`node`) with your system package manager".to_string()
        }
        HelperKind::JavaSource => {
            "install a JDK 11+ (`java`) with your system package manager".to_string()
        }
        HelperKind::DotnetAssembly => "install a .NET 8 SDK (`dotnet`)".to_string(),
        HelperKind::Executable => missing_helper_hint(lang),
    }
}

/// The scripted-helper filename to also look for, for a language whose helper
/// ships as a script rather than a native binary (pyindex.py, tsindex.js).
fn helper_script_name(lang: Lang) -> Option<String> {
    let base = lang.helper_base();
    match lang {
        Lang::Python => Some(format!("{base}.py")),
        Lang::TypeScript => Some(format!("{base}.js")),
        Lang::CSharp => Some(format!("{base}.dll")),
        Lang::Java => Some(format!("{base}.java")),
        Lang::Go | Lang::Rust | Lang::CCpp => None,
    }
}

/// The helper packaged with the running binary, if there is one: adjacent, or
/// in the pkgshare dir a package manager files the archive's non-binary
/// members into. Step 2 of [`resolve_helper`], and the sibling a helper found
/// by any other step is compared against ([`helper_drift`]).
fn bundled_helper(lang: Lang) -> Option<ResolvedHelper> {
    let base = lang.helper_base();
    let script_name = helper_script_name(lang);
    let exe = std::env::current_exe().ok()?;
    for dir in packaged_helper_dirs(exe.parent()?) {
        let cand = dir.join(base);
        if cand.is_file() {
            return Some(classify_helper(lang, &cand, "bundled"));
        }
        if let Some(script) = &script_name {
            let cand_script = dir.join(script);
            if cand_script.is_file() {
                return Some(classify_helper(lang, &cand_script, "bundled"));
            }
        }
    }
    None
}

/// How long a helper gets to answer `--packet-schema`. The contract is that it
/// answers before loading anything, so a real helper takes milliseconds; the
/// bound is for a program that is not one (a wrapper that ignores its
/// arguments and starts a full retrieval).
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// The content version of a helper on disk, or `None` when it
/// cannot be established.
///
/// A scripted helper IS one source file, so its version is read off the file:
/// no interpreter start, and a copy from before the handshake still gets a
/// version to compare. A native helper is asked with `--packet-schema`.
///
/// Every failure is `None`, never an error. This feeds a warning, and a
/// warning that cannot be computed must not cost anyone their scan.
fn helper_content_version(helper: &ResolvedHelper) -> Option<String> {
    let mut cmd = match helper.kind {
        HelperKind::PyScript | HelperKind::NodeScript | HelperKind::JavaSource => {
            let bytes = std::fs::read(&helper.path).ok()?;
            return Some(helper_drift::content_version(&bytes));
        }
        HelperKind::Executable => std::process::Command::new(&helper.path),
        HelperKind::DotnetAssembly => {
            let mut c = std::process::Command::new("dotnet");
            c.arg(&helper.path);
            c
        }
    };
    let mut child = cmd
        .arg("--packet-schema")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + HANDSHAKE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let mut stdout = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take()?, &mut stdout).ok()?;
    helper_drift::parse_handshake(&stdout)
}

/// Is the helper that is about to run a different build from the one this rvl
/// ships? `Some(text)` is the statement for the reader; `None` means "the
/// same" or "nothing to compare against".
///
/// The shipped sibling is the bundled helper when one exists, otherwise the
/// copy embedded in this binary, otherwise the goindex source this binary was
/// built from ([`built_from_version`]). A helper resolved from one of the first
/// two slots is its own reference, with one exception: a BUNDLED helper is
/// still compared with the embedded copy or the built-from source, and that
/// pair is the one that actually went stale in the field. `make install` puts pyindex.py beside rvl, a later build of rvl
/// replaces only the binary, and the adjacent script outranks the newer one
/// carried inside it.
///
/// An env override is compared too. It is deliberate when it is typed and a
/// stale shadow when it is a forgotten export in a shell profile, and the
/// output cannot tell which, so it says what it measured.
fn helper_drift(lang: Lang, ran: &ResolvedHelper) -> Option<String> {
    if ran.source == "embedded" {
        return None;
    }
    let same_file = |a: &Path, b: &Path| match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    };
    let bundled = bundled_helper(lang).filter(|b| !same_file(&b.path, &ran.path));
    let (shipped, label) = match (ran.source.as_str(), bundled) {
        (source, Some(b)) if source != "bundled" => (
            helper_content_version(&b)?,
            format!("the bundled {}", b.path.display()),
        ),
        _ => match embedded_for(lang) {
            Some(embedded) => (
                helper_drift::content_version(embedded.contents.as_bytes()),
                format!("the copy embedded in this {BIN}"),
            ),
            None => (
                built_from_version(lang)?.to_string(),
                format!(
                    "the {} source this {BIN} was built from",
                    lang.helper_base()
                ),
            ),
        },
    };
    helper_drift::describe(helper_content_version(ran).as_deref(), &shipped, &label)
}

/// The content version of the native helper source this binary was built
/// beside, hashed by build.rs. goindex is neither embedded nor, on a source
/// build, bundled, so without this a goindex on PATH had no sibling and an old
/// one scanned silently: a stale goindex reported 0 Go sites with no warning.
fn built_from_version(lang: Lang) -> Option<&'static str> {
    match lang {
        Lang::Go => option_env!("RVL_GOINDEX_CONTENT_VERSION"),
        _ => None,
    }
}

/// Locate the retriever helper for `lang`, failing closed with actionable
/// guidance when none is found (never silently skip a detected language, that
/// would under-report). Precedence:
///   1. env override (`RVL_GOINDEX` / `RVL_PYINDEX` / ...),
///   2. a helper packaged with the binary (adjacent, or in its pkgshare dir),
///   3. the copy extracted from THIS binary (pyindex/tsindex/javaindex),
///   4. a helper the user built into the canonical helper dir,
///   5. a helper on `PATH` (for Python, `pyindex` or `pyindex.py`).
///
/// Packaged beats embedded so a deliberately installed helper — the Makefile's
/// `make helpers`, a release archive's goindex — still wins over the carried
/// copy. Embedded beats the canonical dir so a hand-dropped copy of a script
/// we carry cannot go stale unnoticed (extraction repairs its own file; it
/// would never repair one found ahead of it). Both beat PATH, so a fresh
/// machine needs no PATH surgery and an unrelated `pyindex` cannot quietly
/// answer for ours. Every step records WHERE it found the file and the
/// "retrievers:" roll-call prints it: a shadowing helper is undiagnosable from
/// any other line of output.
fn resolve_helper(lang: Lang) -> anyhow::Result<ResolvedHelper> {
    // (1) explicit env override wins.
    if let Some(p) = std::env::var_os(lang.env_override()) {
        let p = PathBuf::from(p);
        anyhow::ensure!(
            p.exists(),
            "{} points at {} which does not exist",
            lang.env_override(),
            p.display()
        );
        return Ok(classify_helper(
            lang,
            &p,
            &format!("env:{}", lang.env_override()),
        ));
    }
    let base = lang.helper_base();
    let script_name = helper_script_name(lang);
    // (2) packaged with the binary.
    if let Some(bundled) = bundled_helper(lang) {
        return Ok(bundled);
    }
    // (3) the copy carried inside this binary, written out on first use.
    // Best-effort: an unwritable HOME degrades to the PATH lookup below rather
    // than failing a scan that a helper on PATH could have served.
    let mut extract_failure: Option<String> = None;
    if let Some(embedded) = embedded_for(lang) {
        match embedded_helpers::ensure(embedded) {
            Ok(path) => return Ok(classify_helper(lang, &path, "embedded")),
            Err(e) => extract_failure = Some(format!("{e:#}")),
        }
    }
    // (4) a helper the user built themselves, in the canonical helper dir.
    // This is the other half of the install hints below: a message that names
    // a location and then also demands an env var pointing at that same
    // location has not actually removed a step.
    for dir in embedded_helpers::install_dirs(base) {
        let cand = dir.join(base);
        if cand.is_file() {
            return Ok(classify_helper(lang, &cand, "installed"));
        }
        if let Some(script) = &script_name {
            let cand_script = dir.join(script);
            if cand_script.is_file() {
                return Ok(classify_helper(lang, &cand_script, "installed"));
            }
        }
    }
    // (5) on PATH.
    if let Some(found) = find_on_path(base) {
        return Ok(classify_helper(lang, &found, "PATH"));
    }
    if let Some(script) = &script_name {
        if let Some(found) = find_on_path(script) {
            return Ok(classify_helper(lang, &found, "PATH"));
        }
    }
    // Name the extraction failure when there was one: "no helper found" would
    // send the reader hunting for an install that this binary already carries.
    if let Some(why) = extract_failure {
        anyhow::bail!(
            "no {base} helper for detected {lang} sources ({why}): {hint}",
            hint = missing_helper_hint(lang),
        );
    }
    anyhow::bail!(
        "no {base} helper found for detected {lang} sources: {hint}",
        hint = missing_helper_hint(lang),
    )
}

/// Build the full argv (program first) for invoking a resolved helper against
/// `root`, tagging the snapshot `name`. When `files` is non-empty, append
/// `--files a,b,c` (repo-relative paths) so the helper emits packets ONLY for
/// those files, the incremental reload path both goindex and pyindex support.
/// `file_list` names the file holding the source files the helper reads
/// ([`FileList`]); without one the helper walks `root` itself.
/// Pure, so command construction is unit-testable without spawning a process.
/// The largest `--files` payload one invocation may carry, in bytes.
///
/// Linux caps a SINGLE argv entry at MAX_ARG_STRLEN = 32 pages = 128 KiB,
/// independently of ARG_MAX (2 MiB on a typical box). The spawn then fails
/// before the helper runs, and because the incremental path is fail-open the
/// scan reported a degraded result rather than a crash.
///
/// 96 KiB, not 128: the payload is one argument among several, and the kernel
/// also counts the environment against ARG_MAX. The headroom costs one extra
/// invocation on a very large batch and removes a cliff nobody would diagnose
/// from the error text.
const MAX_FILES_ARG_BYTES: usize = 96 * 1024;

/// Split `files` into batches whose comma-joined length stays under
/// [`MAX_FILES_ARG_BYTES`], so each batch survives exec.
///
/// A single path longer than the cap is still emitted, alone, rather than
/// dropped: losing a file silently is the failure mode this whole work keeps
/// finding, and an over-long path fails loudly at exec with the path in the
/// error instead.
fn chunk_files(files: &[String], cap: usize) -> Vec<Vec<String>> {
    if files.is_empty() {
        return vec![];
    }
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut len = 0usize;
    for f in files {
        // +1 for the comma that will join this entry to the previous one.
        let add = f.len() + usize::from(!cur.is_empty());
        if !cur.is_empty() && len + add > cap {
            out.push(std::mem::take(&mut cur));
            len = 0;
        }
        len += f.len() + usize::from(!cur.is_empty());
        cur.push(f.clone());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn helper_argv(
    helper: &ResolvedHelper,
    root: &Path,
    name: &str,
    files: &[String],
    file_list: Option<&Path>,
) -> Vec<String> {
    let root = root.display().to_string();
    let helper_path = helper.path.display().to_string();
    let mut tail = vec![
        "--retrieve".to_string(),
        "--root".to_string(),
        root,
        "--name".to_string(),
        name.to_string(),
    ];
    if !files.is_empty() {
        tail.push("--files".to_string());
        tail.push(files.join(","));
    }
    if let Some(list) = file_list {
        tail.push("--file-list".to_string());
        tail.push(list.display().to_string());
    }
    match helper.kind {
        HelperKind::Executable => std::iter::once(helper_path).chain(tail).collect(),
        HelperKind::PyScript => std::iter::once("python3".to_string())
            .chain(std::iter::once(helper_path))
            .chain(tail)
            .collect(),
        HelperKind::NodeScript => std::iter::once("node".to_string())
            .chain(std::iter::once(helper_path))
            .chain(tail)
            .collect(),
        HelperKind::DotnetAssembly => std::iter::once("dotnet".to_string())
            .chain(std::iter::once(helper_path))
            .chain(tail)
            .collect(),
        HelperKind::JavaSource => std::iter::once("java".to_string())
            .chain(std::iter::once(helper_path))
            .chain(tail)
            .collect(),
    }
}

/// Exit code by which a retriever helper says "I ran correctly and am
/// DECLINING to analyse this tree".
///
/// A distinct code is necessary because the obvious candidates are already
/// taken by real failures: rustindex exits 2 from its generic error arm and
/// cindex exits 2 on a usage error, so 2 cannot also mean "declined". Without
/// a separate value the orchestrator has only the stderr text to go on, and
/// classifying behaviour by log wording silently reclassifies the day someone
/// rewords a message.
const HELPER_EXIT_ABSTAIN: i32 = 3;

/// A helper says its PREREQUISITE is missing: the tool it drives is not
/// installed. Distinct from both an abstention and a failure --
/// nothing is broken and nothing was declined, the machine simply is not set up
/// yet, and the fix is an install command rather than a bug report.
const HELPER_EXIT_PREREQ_MISSING: i32 = 4;

/// javaindex `--narrow` found a listed file it cannot load from a source
/// root. The same call without `--narrow` reads it.
const JAVAINDEX_EXIT_UNROOTED: i32 = 5;

/// A narrowed helper run that the helper refused: run it again whole.
#[derive(Debug)]
struct NarrowRefused;

impl std::fmt::Display for NarrowRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the helper cannot narrow this file list")
    }
}

impl std::error::Error for NarrowRefused {}

/// Why a language contributed no packets to the scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DegradeKind {
    /// The helper ran and deliberately declined: it can tell it has no basis
    /// to analyse this tree (rustindex with no cargo workspace) and refuses to
    /// guess. Not an error, and must not be reported as one.
    Abstained,
    /// The helper, or the toolchain it drives, is NOT INSTALLED.
    /// Reported separately from a failure because the two ask
    /// for opposite things from the reader: a failure is a defect to report, a
    /// missing prerequisite is a command to run. Shipping the helper binary is
    /// necessary and not sufficient -- rustindex ships and still needs a rustup
    /// component -- so this is the ordinary state on a fresh machine, not an
    /// edge case.
    NotInstalled,
    /// The helper crashed, was missing, or exited non-zero for any other
    /// reason. Something is broken.
    Failed,
}

/// One language that produced no packets, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
struct LangDegradation {
    lang: Lang,
    kind: DegradeKind,
    reason: String,
}

/// A gap the verdict may name without calling the scan NOT CLEAN or failing a
/// hook: the helper, or the toolchain it drives, is not installed, for any
/// language. A helper that is installed and fails is still a gap the verdict
/// will not pass over. Every caller that decides how loud a gap is reads this;
/// a full scan that reads nothing at all is refused apart, by
/// [`unreadable_repo_refusal`].
fn is_soft_gap(kind: DegradeKind) -> bool {
    kind == DegradeKind::NotInstalled
}

/// The refusal for a full scan that can read no code at all: every language
/// with production sources went unread because its helper or toolchain is not
/// installed. `None` when any of them was read, or when one went unread for
/// another reason, which the verdict reports instead. Never asked on a hook
/// scan, which names a missing tool and does not block on it.
fn unreadable_repo_refusal(production: &[Lang], degraded: &[LangDegradation]) -> Option<String> {
    let missing: Vec<&LangDegradation> = production
        .iter()
        .map(|&l| {
            degraded
                .iter()
                .find(|d| d.lang == l && d.kind == DegradeKind::NotInstalled)
        })
        .collect::<Option<_>>()?;
    if missing.is_empty() {
        return None;
    }
    let list = missing
        .iter()
        .map(|d| format!("  {}: {}", d.lang, d.reason))
        .collect::<Vec<_>>()
        .join("\n");
    Some(format!(
        "{BIN} cannot check this repository: this is a setup problem, not a finding. No \
         language here with production sources could be read, because the tool each needs is \
         not installed:\n{list}\n\n{BIN} cannot check this repository until one of them is \
         installed. Install it with the command above, or set RVL_ALLOW_MISSING_HELPERS=1 to \
         scan the lanes that need no helper deliberately."
    ))
}

/// Classify a helper's non-success exit. Success is handled by the caller;
/// everything that reaches here is a degradation of some kind.
///
/// `None` means the process was killed by a signal, which is a failure rather
/// than a decline: the helper never got as far as deciding anything.
fn classify_helper_exit(code: Option<i32>) -> DegradeKind {
    match code {
        Some(HELPER_EXIT_ABSTAIN) => DegradeKind::Abstained,
        Some(HELPER_EXIT_PREREQ_MISSING) => DegradeKind::NotInstalled,
        _ => DegradeKind::Failed,
    }
}

/// Is this retrieval result fatal to the scan?
///
/// Default is fail-OPEN per language, which is what `--strict`'s own help text
/// has always promised ("Fail CLOSED when ... a retriever errors (CI). Default
/// is fail-open"). Two things override that:
///
///   `strict`  CI asked for a whole answer or none.
///   ALL detected languages degraded. Degrading to zero languages is not
///             degradation, it is a total failure rendered as "0 findings".
///             A clean report over nothing scanned is the single outcome that
///             must never be quiet, so this is fatal at any strictness.
fn retrieval_verdict(
    detected: usize,
    degraded: &[LangDegradation],
    strict: bool,
) -> anyhow::Result<Option<String>> {
    if degraded.is_empty() {
        return Ok(None);
    }
    let summary = degraded
        .iter()
        .map(|d| format!("{} ({})", d.lang, d.reason))
        .collect::<Vec<_>>()
        .join("; ");
    // A HELPER THAT IS NOT INSTALLED IS NOT A FAILURE. When every language
    // that went unread is unread for that reason alone, the scan read what it
    // could; the verdict line names it and COVERAGE carries its install
    // command. `--strict` still asks for the whole answer.
    if !strict && degraded.iter().all(|d| is_soft_gap(d.kind)) {
        return Ok(None);
    }
    if detected > 0 && degraded.len() >= detected {
        // TOTAL RETRIEVAL FAILURE IS A DEGRADATION, NOT AN ABORT. It used to
        // bail, which discarded the lanes that need no retriever at all --
        // config, secrets and repo structure all walk the tree themselves.
        //
        // The original concern stands and is preserved: reporting zero findings
        // here would be a clean bill of health over an empty scan. That is why
        // the summary is returned rather than swallowed -- COVERAGE renders it
        // as "call-site lane INCOMPLETE" and the reader is told
        // plainly which languages went unread.
        //
        // This is an earlier change one level up: there an EMPTY call-site lane
        // aborted and took the other lanes with it; here a FAILED one did the
        // same. The lesson did not generalise because it was applied at one
        // call site instead of as a principle.
        anyhow::ensure!(
            !strict,
            "--strict: every detected language failed to retrieve, so nothing was scanned: \
             {summary}. Reporting zero findings here would be a clean bill of health over an \
             empty scan."
        );
        return Ok(Some(format!(
            "every detected language failed to retrieve, so no call site was scanned: {summary}"
        )));
    }
    anyhow::ensure!(
        !strict,
        "--strict: retrieval degraded for {summary}. Re-run without --strict to scan the \
         remaining languages."
    );
    Ok(None)
}

/// Run a resolved helper over `root` and return its stdout (the JSONL packet
/// stream). When `files` is non-empty the helper emits only those files'
/// packets.
///
/// A non-zero exit is returned as a typed degradation rather than an error:
/// deciding whether one language's silence should sink the whole scan is the
/// orchestrator's call, not this function's.
/// Is this helper CONTRACTED to put at least one repo-scoped record on its
/// stream every time it runs successfully?
///
/// THE MODEL FIX FOR an earlier change. The old model recorded one number per
/// language -- the SITE count -- so "the retriever produced no packets at all"
/// and "the retriever produced packets and none of them were call sites"
/// collapsed into the same `{"state":"scanned","detail":"0"}`. Only the first
/// is suspicious; the second is an ordinary, common repository. With one number
/// there was no way to tell them apart, so no guard could be written that did
/// not also fire on every Go service that happens to make no client calls.
///
/// The distinction the stream can already carry is a REPO-SCOPED record: a
/// per-run record that exists whether or not any site matched. All seven
/// helpers emit one unconditionally, verified by reading each emit path:
///
///   goindex     `repo_config`, emitted after every successful retrieve
///   tsindex     `repo_config`, "one repo-scoped record per run"
///   javaindex   `repo_config`, "emitted even when empty, like tsindex"
///   rustindex   `rust_workspace_provenance`, unconditional
///   cindex      `retrieval_stats`, unconditional
///   pyindex     `retrieval_stats`, unconditional (this change's follow-up)
///   csindex     `retrieval_stats`, unconditional (same)
///
/// For all of them, a stream with ZERO records rvl recognizes means the helper
/// never reached its own emit path -- it gave up early and still exited 0,
/// which is exactly the shape and is a defect no matter which
/// helper does it. The guard therefore does not depend on any helper's
/// exit-code hygiene.
///
/// pyindex and csindex originally emitted SITE packets only, so the guard was
/// blind for Python and C# -- a pyindex bailing early with zero output was
/// recorded as `scanned, 0 sites`, the exact bug. Both now emit a
/// `retrieval_stats` record on every run (following cindex), deliberately NOT
/// an empty `repo_config`: `rvl_core::parse_stream` folds every `repo_config`
/// on the concatenated multi-language stream into one, so a helper with no
/// construction facts must never put a construction-facts record on the wire.
///
/// The exhaustive match is the contract: a NEW language cannot be added
/// without deciding, in writing, whether its helper honors this.
fn helper_emits_repo_scoped_record(lang: Lang) -> bool {
    match lang {
        Lang::Go
        | Lang::TypeScript
        | Lang::Java
        | Lang::Rust
        | Lang::CCpp
        | Lang::Python
        | Lang::CSharp => true,
    }
}

/// Records on a helper's stream that rvl can RECOGNIZE: a site packet, or a
/// repo-scoped record carrying a non-empty `kind`.
///
/// Textual rather than a full JSON parse, matching the `"site_key"` counting
/// idiom already used for the site total: the stream is re-parsed properly
/// downstream and paying for a second parse of a multi-megabyte stream to
/// answer a yes/no question is not worth it. Over-counting is the safe
/// direction -- it can only make the guard quieter, never noisier.
///
/// A `kind` of `""` deliberately does NOT count. That is not a hypothetical:
/// goindex's zero-value `RepoConfig` serialises as
/// `{"kind":"","snapshot_id":"","constructions":null}`, which is what a helper
/// emits when it bailed before doing any work.
fn recognized_records(text: &str) -> usize {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| l.contains("\"site_key\"") || has_non_empty_kind(l))
        .count()
}

/// `"kind": "<something>"` with a non-empty value, tolerating the whitespace a
/// pretty-printer might insert.
fn has_non_empty_kind(line: &str) -> bool {
    line.split("\"kind\"").skip(1).any(|rest| {
        let Some(rest) = rest.trim_start().strip_prefix(':') else {
            return false;
        };
        let rest = rest.trim_start();
        rest.starts_with('"') && !rest.starts_with("\"\"")
    })
}

/// The structural guard: a language that was DETECTED, whose
/// helper exited 0, and whose stream carried nothing rvl recognizes, did not
/// scan anything -- whatever the exit code claimed.
///
/// Returns the degradation to report, or `None` when the stream is fine.
///
/// This is deliberately INDEPENDENT of helper exit codes. The report's helper
/// printed its error, emitted a degenerate record and exited 0; every downstream
/// honesty mechanism keys on a lane that failed, so all of them stayed silent.
/// Fixing that helper is necessary and not sufficient: the next helper to
/// acquire the same bug would be equally invisible. A check that would have
/// caught it without anyone knowing goindex was broken belongs here, at the one
/// place every helper's output passes through.
///
/// `DegradeKind::Failed` and not `NotInstalled`: something IS broken -- either
/// the helper or the toolchain it drives -- and rvl cannot tell which from here.
/// Fail-open is preserved by the caller: this degrades one language, which
/// renders NOT CLEAN at exit 0 and fails only under `--strict`.
fn empty_stream_degradation(lang: Lang, stream: &str) -> Option<(DegradeKind, String)> {
    if !helper_emits_repo_scoped_record(lang) || recognized_records(stream) > 0 {
        return None;
    }
    Some((
        DegradeKind::Failed,
        format!(
            "{} exited 0 but emitted no packets at all, not even the repo-scoped record it \
             writes on every successful run — so no {lang} source was read. A scan reporting \
             zero findings here would be a clean bill of health over unread code.",
            lang.helper_base()
        ),
    ))
}

/// The guard one level down from [`empty_stream_degradation`]: a helper that
/// exited 0 and wrote its records, but READ NONE of the files it was given.
/// A helper that swallows an error inside its parser (running out of memory,
/// say) can still reach its emit path, and the lane then reads `0 sites`
/// under a green check over code nothing read.
///
/// Every helper counts what it was given and what it read on its
/// `retrieval_stats` record (`files_total`, `files_parsed`); a batched run
/// carries one record per batch, so the counts SUM. A stream with no such
/// record and no site packet says nothing about what it read, and is treated
/// the same way when the helper was given files. `given` is the number rvl
/// handed it, or `None` for a helper that finds its own files (Rust, C/C++).
fn unread_files_degradation(
    lang: Lang,
    stream: &str,
    given: Option<usize>,
) -> Option<(DegradeKind, String)> {
    let (mut total, mut parsed, mut reported) = (0u64, 0u64, false);
    for line in stream.lines().filter(|l| l.contains("\"retrieval_stats\"")) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("kind").and_then(|k| k.as_str()) != Some("retrieval_stats") {
            continue;
        }
        let n = |k: &str| v.get(k).and_then(|n| n.as_u64());
        if let (Some(t), Some(p)) = (n("files_total"), n("files_parsed")) {
            total += t;
            parsed += p;
            reported = true;
        }
    }
    let files = if reported {
        if total == 0 || parsed > 0 {
            return None;
        }
        format!("{total} {lang} file{}", if total == 1 { "" } else { "s" })
    } else {
        let wrote_a_site = stream
            .lines()
            .any(|l| l.contains("\"file_path\"") && !has_non_empty_kind(l));
        if given == Some(0) || wrote_a_site {
            return None;
        }
        match given {
            Some(n) => format!("{n} {lang} file{}", if n == 1 { "" } else { "s" }),
            None => format!("{lang} files"),
        }
    };
    Some((
        DegradeKind::Failed,
        format!(
            "{} exited 0 but read none of the {files} it was given, so no {lang} source was \
             scanned",
            lang.helper_base()
        ),
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_helper(
    lang: Lang,
    helper: &ResolvedHelper,
    root: &Path,
    name: &str,
    files: &[String],
    listed: Option<&[String]>,
    narrow: bool,
    limits: &budget::Limits,
) -> anyhow::Result<Result<String, (DegradeKind, String)>> {
    // The source files rvl chose for this helper, written once and read by
    // every batch. Removed when this function returns.
    let file_list = match listed {
        Some(listed) => Some(
            FileList::write(listed)
                .with_context(|| format!("writing the file list for {}", lang.helper_base()))?,
        ),
        None => None,
    };
    // BATCHED so the `--files` payload cannot exceed the per-argument exec
    // limit. A whole-repo changed set on a large repository is
    // megabytes of paths in one argv entry, and the spawn fails before the
    // helper runs. Batching keeps the existing helper contract exactly as it
    // is -- all seven helpers work unchanged -- and bounds peak memory for the
    // merged stream as a side effect.
    //
    // An empty `files` means "the whole tree", which is a DIFFERENT request
    // from "these zero files", so it must still produce exactly one invocation.
    let batches = if files.is_empty() {
        vec![Vec::new()]
    } else {
        chunk_files(files, MAX_FILES_ARG_BYTES)
    };
    let node_heap_mb = (helper.kind == HelperKind::NodeScript)
        .then(|| {
            node_heap_limit_mb(
                std::env::var(NODE_HEAP_ENV).ok().as_deref(),
                std::env::var("NODE_OPTIONS").ok().as_deref(),
                physical_memory_mb(),
            )
        })
        .flatten();
    let java_heap = java_heap_arg(
        helper.kind,
        std::env::var("JAVA_TOOL_OPTIONS").ok().as_deref(),
        std::env::var("JDK_JAVA_OPTIONS").ok().as_deref(),
    );
    // Once per helper, not per batch: it walks the tree.
    let node_path = (helper.kind == HelperKind::NodeScript).then(|| node_path_for(root));
    let mut merged = String::new();
    for batch in &batches {
        // A spent budget starts nothing: the language degrades like any
        // other that could not be read, and the scan goes on to the lanes
        // that need no helper.
        if let Some(cause) = limits.spent() {
            return Ok(Err((
                DegradeKind::Failed,
                format!(
                    "not run: {cause} was spent before {} could start, so this language is \
                     degraded",
                    helper.path.display()
                ),
            )));
        }
        let mut argv = helper_argv(
            helper,
            root,
            name,
            batch,
            file_list.as_ref().map(FileList::path),
        );
        if narrow {
            argv.push("--narrow".to_string());
        }
        let program = &argv[0];
        let mut cmd = helper_command(&argv, node_heap_mb, java_heap);
        if let Some(node_path) = &node_path {
            cmd.env("NODE_PATH", node_path);
            if let Some(dir) = typescript_install_dir() {
                cmd.env(TS_INSTALL_DIR_ENV, dir);
            }
        }
        let deadline = limits.child_deadline();
        let output = match child::run(&mut cmd, deadline.map(|(at, _)| at)) {
            Ok(child::Ran::Exited(o)) => o,
            // Killed with its whole process group at the deadline. Degraded,
            // never fatal by itself: `retrieval_verdict` decides that, and
            // `--strict` makes it exit 1 like every other degraded lane.
            Ok(child::Ran::TimedOut) => {
                let cause = deadline.map(|(_, c)| c).expect("only a deadline times out");
                return Ok(Err((
                    DegradeKind::Failed,
                    format!(
                        "timed out: {} was still running when {cause} ran out, so its process \
                         group was killed and this language is degraded",
                        helper.path.display()
                    ),
                )));
            }
            // The INTERPRETER is missing, not the helper: `dotnet`, `java`,
            // `node` or `python3` is absent even though the helper file itself
            // resolved. That is the same "not set up yet" state a helper's own
            // exit 4 reports, and it must degrade this one language rather than
            // abort the scan — a polyglot repo whose C# toolchain is absent
            // still has four other languages worth reading.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Err((
                    DegradeKind::NotInstalled,
                    format!(
                        "`{program}` is not installed, so {} cannot run; {}",
                        helper.path.display(),
                        runtime_install_hint(lang, helper.kind)
                    ),
                )));
            }
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("running retriever helper `{program}`"))
                );
            }
        };
        if !output.status.success() {
            if narrow && output.status.code() == Some(JAVAINDEX_EXIT_UNROOTED) {
                return Err(anyhow::Error::new(NarrowRefused));
            }
            let kind = classify_helper_exit(output.status.code());
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let mut reason = helper_degrade_reason(kind, &output.status, &stderr);
            if helper.kind == HelperKind::NodeScript && node_aborted(&output.status) {
                reason = format!("{}; {reason}", node_abort_hint(node_heap_mb));
            }
            return Ok(Err((kind, reason)));
        }
        merged.push_str(&String::from_utf8_lossy(&output.stdout));
    }
    // The structural guard runs on the MERGED stream, after every batch: one
    // batch legitimately contributing nothing is not the failure being looked
    // for, a whole run contributing nothing is.
    if let Some(d) = empty_stream_degradation(lang, &merged) {
        return Ok(Err(d));
    }
    let given = if files.is_empty() {
        listed.map(<[String]>::len)
    } else {
        Some(files.len())
    };
    if let Some(d) = unread_files_degradation(lang, &merged, given) {
        return Ok(Err(d));
    }
    Ok(Ok(merged))
}

/// The command for a helper's `argv`, with the interpreter's heap limit
/// ahead of the script: V8 and the JVM read their options at startup, and
/// anything after `tsindex.js` or `javaindex.java` is the helper's argument.
fn helper_command(
    argv: &[String],
    node_heap_mb: Option<u64>,
    java_heap: Option<&str>,
) -> std::process::Command {
    let (program, args) = argv.split_first().expect("argv always has a program");
    let mut cmd = std::process::Command::new(program);
    if let Some(mb) = node_heap_mb {
        cmd.arg(format!("--max-old-space-size={mb}"));
    }
    cmd.args(java_heap);
    cmd.args(args);
    cmd
}

/// Operator override for the heap limit a `node` helper runs under, in MB.
/// `0` passes no limit at all and leaves node to its own default.
const NODE_HEAP_ENV: &str = "RVL_NODE_MAX_OLD_SPACE_MB";

/// The most heap rvl grants a `node` helper on its own initiative, in MB.
const NODE_HEAP_CAP_MB: u64 = 16 * 1024;

/// The V8 old-space limit, in MB, to start a `node` helper with; `None` passes
/// no flag.
///
/// A fixed limit under an input that grows is the defect, so the limit is
/// derived from the host instead: half of physical memory, which leaves the
/// other half for rvl, the OS and the file cache, capped at
/// [`NODE_HEAP_CAP_MB`]. This is a ceiling on growth, not a reservation; a
/// small repo uses what it used before.
///
/// Precedence, most specific first:
///   1. [`NODE_HEAP_ENV`], a positive integer of MB, or `0` for no flag. An
///      unparseable value is ignored rather than fatal.
///   2. A `NODE_OPTIONS` that already sets `--max-old-space-size`: the child
///      inherits it, and a command-line flag would override what the operator
///      set on purpose.
///   3. Half of physical memory, capped. Unknown memory size passes no flag.
fn node_heap_limit_mb(
    env_override: Option<&str>,
    node_options: Option<&str>,
    physical_mb: Option<u64>,
) -> Option<u64> {
    if let Some(mb) = env_override.and_then(|v| v.trim().parse::<u64>().ok()) {
        return (mb > 0).then_some(mb);
    }
    // V8 accepts the flag spelled with dashes or underscores.
    if node_options.is_some_and(|o| o.replace('_', "-").contains("--max-old-space-size")) {
        return None;
    }
    physical_mb
        .map(|mb| (mb / 2).min(NODE_HEAP_CAP_MB))
        .filter(|mb| *mb > 0)
}

/// The heap limit a `java` helper runs under: half of the memory the JVM
/// sees, which is the container's limit inside one. Java's own default is a
/// quarter, too little for the analysis of a large tree.
const JAVA_HEAP_ARG: &str = "-XX:MaxRAMPercentage=50";

/// The JVM options that set a heap limit. An operator who sets one in
/// `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS` meant it, and a command-line
/// option would override it.
const JAVA_HEAP_OPTIONS: [&str; 3] = ["-Xmx", "-XX:MaxHeapSize", "-XX:MaxRAMPercentage"];

/// The option to start `kind` with ahead of its script: [`JAVA_HEAP_ARG`] for
/// a Java source helper whose inherited options set no heap limit, else none.
fn java_heap_arg(
    kind: HelperKind,
    java_tool_options: Option<&str>,
    jdk_java_options: Option<&str>,
) -> Option<&'static str> {
    let sets_heap = |opts: Option<&str>| {
        opts.unwrap_or("")
            .split_whitespace()
            .any(|o| JAVA_HEAP_OPTIONS.iter().any(|h| o.starts_with(h)))
    };
    (kind == HelperKind::JavaSource
        && !sets_heap(java_tool_options)
        && !sets_heap(jdk_java_options))
    .then_some(JAVA_HEAP_ARG)
}

/// Physical memory of this host in MB, when the platform will say.
#[cfg(unix)]
fn physical_memory_mb() -> Option<u64> {
    // SAFETY: sysconf takes no pointers and has no preconditions; it returns
    // -1 for a name it does not support, which the conversion rejects.
    let (pages, page_size) = unsafe {
        (
            libc::sysconf(libc::_SC_PHYS_PAGES),
            libc::sysconf(libc::_SC_PAGESIZE),
        )
    };
    let bytes = u64::try_from(pages)
        .ok()?
        .checked_mul(u64::try_from(page_size).ok()?)?;
    Some(bytes / (1024 * 1024))
}

#[cfg(not(unix))]
fn physical_memory_mb() -> Option<u64> {
    None
}

/// Did `node` abort? V8 calls abort() when the heap is exhausted, so the
/// process dies of SIGABRT; a wrapper shell reports the same death as exit 134.
fn node_aborted(status: &std::process::ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if status.signal() == Some(libc::SIGABRT) {
            return true;
        }
    }
    status.code() == Some(134)
}

/// What to tell the reader when a `node` helper aborted. The raw status is
/// "signal: 6" followed by a frame of a native stack trace, which names neither
/// the cause nor the one setting that moves the ceiling.
fn node_abort_hint(limit_mb: Option<u64>) -> String {
    let limit = match limit_mb {
        Some(mb) => format!("the {mb} MB heap limit rvl set"),
        None => "node's own heap limit".to_string(),
    };
    format!(
        "node aborted, which is how V8 reports an exhausted heap; it ran under {limit}. \
         Set {NODE_HEAP_ENV}=<MB> to raise it"
    )
}

/// `NODE_PATH` for a `node` helper scanning `root`.
///
/// tsindex drives the real TypeScript compiler API, so it needs the
/// `typescript` package at runtime. Node resolves `require` by walking up from
/// the SCRIPT's directory, and once the script is extracted to
/// `~/.revelara/helpers/<version>/` that walk never reaches the repository
/// being scanned — even though almost every TypeScript repo already has
/// `typescript` in its own `node_modules`. Pointing NODE_PATH at the scanned
/// tree makes the common case need no install at all, and uses the project's
/// OWN compiler version, which is the more faithful answer anyway.
///
/// In order:
///   1. an existing NODE_PATH: an operator who set it meant it;
///   2. the scanned root's `node_modules`;
///   3. the `node_modules` of every TypeScript project BELOW the root (a
///      directory holding a `tsconfig.json`), because a monorepo's compiler
///      usually lives in `frontend/node_modules`, not at the root;
///   4. the compiler rvl itself asks the user to install, in a directory
///      that does not change with the rvl version (see
///      [`typescript_install_dir`]), so an upgrade keeps it.
///
/// Entries 3 and 4 are added only when the `node_modules` exists: an absent
/// one can resolve nothing, and a large monorepo would otherwise fill
/// NODE_PATH with dead entries.
fn node_path_for(root: &Path) -> std::ffi::OsString {
    let mut parts: Vec<PathBuf> = std::env::var_os("NODE_PATH")
        .filter(|p| !p.is_empty())
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    parts.push(root.join("node_modules"));
    let ours = typescript_install_dir().map(|d| d.join("node_modules"));
    for modules in typescript_project_dirs(root)
        .into_iter()
        .map(|d| d.join("node_modules"))
        .chain(ours)
    {
        if modules.is_dir() && !parts.contains(&modules) {
            parts.push(modules);
        }
    }
    std::env::join_paths(&parts).unwrap_or_else(|_| root.join("node_modules").into_os_string())
}

/// Every directory below `root` (not `root` itself) that holds a
/// `tsconfig.json`, sorted so NODE_PATH is the same on every run. Skips the
/// trees the scan skips: a `tsconfig.json` inside `node_modules` belongs to a
/// dependency, not to the project.
fn typescript_project_dirs(root: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = rvl_core::walk::walker(root)
        .entries()
        .filter(|e| e.is_dir && e.path.join("tsconfig.json").is_file())
        .map(|e| e.path)
        .collect();
    found.sort();
    found
}

/// Tells tsindex where its install command should put the compiler, so the
/// command it prints names [`typescript_install_dir`] rather than the
/// versioned directory the script happens to run from.
const TS_INSTALL_DIR_ENV: &str = "RVL_TS_INSTALL_DIR";

/// Where rvl asks the user to install the TypeScript compiler:
/// `~/.revelara/helpers/typescript-<major>/` (under `RVL_HELPER_DIR` when that
/// is set), `<major>` being the major version of the pin tsindex enforces.
///
/// NOT the versioned helper directory: every rvl release extracts its helpers
/// to a new `<version>` directory, and a compiler installed beside the
/// previous release's script would be lost on each upgrade. One directory per
/// supported major survives upgrades while a future move to another major
/// still gets a fresh install instead of a compiler the helper rejects.
fn typescript_install_dir() -> Option<PathBuf> {
    let base = match std::env::var_os(embedded_helpers::HELPER_DIR_ENV) {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => {
            let home = std::env::var_os("HOME").filter(|h| !h.is_empty())?;
            Path::new(&home).join(".revelara").join("helpers")
        }
    };
    Some(base.join(format!(
        "typescript-{}",
        typescript_major(&doctor::ts_requirement())
    )))
}

/// The major version of an npm range like `^5.9.3`: its first run of digits.
fn typescript_major(requirement: &str) -> String {
    requirement
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|m| !m.is_empty())
        .unwrap_or("5")
        .to_string()
}

/// The command that installs a compiler tsindex accepts into
/// [`typescript_install_dir`].
fn typescript_install_command(dir: &Path) -> String {
    format!(
        "npm install --no-audit --no-fund --prefix {} \"typescript@{}\"",
        dir.display(),
        doctor::ts_requirement()
    )
}

/// A one-line reason for a degradation, for the COVERAGE block.
///
/// An abstaining helper explains itself in its last stderr line, and that
/// sentence is the useful one ("cargo workspace ... failed to load"). A failed
/// helper's stderr is a crash dump, so the exit status leads and the detail
/// follows.
fn helper_degrade_reason(
    kind: DegradeKind,
    status: &std::process::ExitStatus,
    stderr: &str,
) -> String {
    let last = stderr
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("no detail on stderr")
        .trim();
    match kind {
        DegradeKind::Abstained => last.to_string(),
        // No exit status in the message: nothing crashed, and quoting a status
        // code invites the reader to debug a tool that is simply absent.
        DegradeKind::NotInstalled => last.to_string(),
        DegradeKind::Failed => format!("{status}: {last}"),
    }
}

/// The files one stream's helper parsed only partly or could not read, as
/// COVERAGE rows: one for `lang`, or, for a stream of no known language, one
/// per language of the paths. Empty when the helper named none. The roll-call
/// note below says WHY from the same record; this is the count the `--out`
/// document carries, the same on the full and the incremental path.
fn parse_incomplete_of(
    lang: Option<Lang>,
    cfg: &rvl_core::RepoConfig,
) -> Vec<render::ParseIncomplete> {
    let mut by_lang: std::collections::BTreeMap<Option<Lang>, Vec<String>> = Default::default();
    for p in &cfg.parse_incomplete_paths {
        let l = lang.or_else(|| lang_of_path(Path::new(p)));
        by_lang.entry(l).or_default().push(p.clone());
    }
    by_lang
        .into_iter()
        .map(|(l, paths)| parse_incomplete_row(l, paths))
        .collect()
}

/// One language's COVERAGE row for the files it parsed only partly or could
/// not read. Only cindex reads a file in part; every other helper names a
/// file it could not read at all, which keeps the verdict from saying clean.
fn parse_incomplete_row(lang: Option<Lang>, mut paths: Vec<String>) -> render::ParseIncomplete {
    paths.sort();
    render::ParseIncomplete {
        lang: lang.map_or_else(|| "retrieved stream".to_string(), |l| l.to_string()),
        count: paths.len(),
        unread: lang.is_some_and(|l| l != Lang::CCpp),
        paths,
    }
}

/// `--strict` asks for a whole answer or none, so a file in scope that a
/// helper could not read fails the scan, as a degraded language does.
fn refuse_unread_files(strict: bool, rows: &[render::ParseIncomplete]) -> anyhow::Result<()> {
    let unread: Vec<&String> = rows
        .iter()
        .filter(|p| p.unread)
        .flat_map(|p| &p.paths)
        .collect();
    anyhow::ensure!(
        !strict || unread.is_empty(),
        "--strict: {} file(s) could not be read: {}. Re-run without --strict to scan the rest.",
        unread.len(),
        unread
            .iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    Ok(())
}

/// Did the helper parse some of its units only PARTLY? Read off the
/// `retrieval_stats` record(s) on one language's stream: `tus_incomplete`
/// counts units whose parse raised errors, which clang recovers from by
/// dropping the construct, calls and all. Such a unit's zero
/// is not a complete zero, and the roll-call must not print it like one.
///
/// Returns the one-line explanation, or None for a clean parse or for a
/// helper that does not report the field. A batched run carries one record
/// per batch, so the counts SUM.
fn incomplete_parse_note(stream: &str) -> Option<String> {
    let (mut incomplete, mut parsed, mut headers, mut undeclared) = (0u64, 0u64, 0u64, 0u64);
    for line in stream.lines().filter(|l| l.contains("\"retrieval_stats\"")) {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("kind").and_then(|k| k.as_str()) != Some("retrieval_stats") {
            continue;
        }
        let n = |k: &str| v.get(k).and_then(|n| n.as_u64()).unwrap_or(0);
        incomplete += n("tus_incomplete");
        parsed += n("tus_parsed");
        headers += n("includes_missing");
        undeclared += n("decls_unresolved");
    }
    if incomplete == 0 {
        return None;
    }
    let plural = |n: u64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    let mut causes = Vec::new();
    if headers > 0 {
        causes.push(plural(headers, "header not found", "headers not found"));
    }
    if undeclared > 0 {
        causes.push(plural(
            undeclared,
            "undeclared identifier",
            "undeclared identifiers",
        ));
    }
    let causes = if causes.is_empty() {
        String::new()
    } else {
        format!(" ({})", causes.join(", "))
    };
    Some(format!(
        "{incomplete} of {} had parse errors{causes}; calls clang could not build are not counted",
        plural(parsed, "translation unit", "translation units")
    ))
}

/// Did rustindex leave a cargo workspace out because of its size? Read off the
/// `rust_workspace_provenance` record: rust-analyzer's memory grows with the
/// crates it loads, so a workspace over the crate limit is not indexed.
/// Its sites are missing, and the roll-call must say so.
///
/// Returns the one-line explanation, or None when every wanted workspace was
/// indexed or the helper does not report the field.
fn rust_too_large_note(stream: &str) -> Option<String> {
    let reasons: Vec<String> = stream
        .lines()
        .filter(|l| l.contains("\"rust_workspace_provenance\""))
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter(|v| v["kind"] == "rust_workspace_provenance")
        .flat_map(|v| v["workspaces"].as_array().cloned().unwrap_or_default())
        .filter_map(|w| w["too_large"].as_str().map(str::to_string))
        .collect();
    if reasons.is_empty() {
        return None;
    }
    Some(format!(
        "{}; not indexed, to bound rust-analyzer memory (RVL_RUSTINDEX_MAX_CRATES raises the \
         limit)",
        reasons.join("; ")
    ))
}

/// Derive the snapshot tag for a scan target: the canonical base name of
/// `path`, falling back to "repo" when that is unavailable (e.g. `.` at `/`).
fn snapshot_name(path: &Path) -> String {
    std::fs::canonicalize(path)
        .ok()
        .as_deref()
        .and_then(Path::file_name)
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "repo".to_string())
}

/// Fail loudly when the scan target cannot be READ, so that an empty walk can
/// safely be read as "nothing here".
///
/// The source walks below pass over unreadable directories on purpose: one
/// unreadable vendored directory must not abort a whole scan. That tolerance
/// means a target that does not exist, is a file rather than a tree, or is
/// mode-000 produces exactly the same empty result as a docs-only repository.
/// One of those is a clean pass and the other is a scanner that never looked;
/// this is the check that keeps them apart.
///
/// `scan_preflight` already refuses a target that does not stat
/// as a directory, and for the same reason. This adds the dimension it cannot
/// see — a directory that exists but cannot be OPENED — and it lives here, on
/// the walk itself, so `report --incremental` and any future caller that never
/// passes through the `scan` dispatch inherit the guarantee rather than having
/// to remember it.
fn ensure_scannable_root(path: &Path) -> anyhow::Result<()> {
    let md = std::fs::metadata(path).with_context(|| format!("cannot scan {}", path.display()))?;
    anyhow::ensure!(
        md.is_dir(),
        "cannot scan {}: not a directory (pass a repository root, or --retrieved for a \
         prebuilt packet stream)",
        path.display()
    );
    std::fs::read_dir(path).with_context(|| format!("cannot read {}", path.display()))?;
    Ok(())
}

/// Collect the candidate source files (`*.go` / `*.py` / `*.ts` / `*.cs`)
/// under `root` for the incremental hash-gate, using the same shared walk
/// `detect_languages` relies on. Paths are
/// `root`-prefixed so they hash directly and strip cleanly back to the
/// repo-relative form the helpers emit.
fn walk_source_files(root: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = rvl_core::walk::walker(root)
        .files()
        .filter(|path| match path.extension().and_then(|e| e.to_str()) {
            Some("go" | "py" | "rs" | "cs" | "java" | "c" | "cc" | "cpp" | "cxx") => true,
            Some("ts" | "tsx") => !is_declaration_ts(path),
            _ => false,
        })
        .collect();
    out.sort();
    out
}

/// The repo-relative, forward-slashed spelling of `file` under `root`. Matches
/// the `file_path` the helpers emit (`filepath.Rel` + `ToSlash` on the Go side,
/// `os.path.relpath` + `/` on the Python side), so a candidate path lines up
/// with the sites retrieved from it.
fn repo_relative(root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// The language whose helper retrieves a given source file, by extension. A
/// TypeScript declaration file (`*.d.ts`) is types-only and maps to no helper.
/// C/C++ HEADERS map to no helper: a header is never retrieved on its own.
/// A changed header instead invalidates the TUs that include it, through the
/// include graph cindex reports and the packet index stores.
fn lang_of_path(path: &Path) -> Option<Lang> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("go") => Some(Lang::Go),
        Some("py") => Some(Lang::Python),
        Some("rs") => Some(Lang::Rust),
        Some("ts") | Some("tsx") if !is_declaration_ts(path) => Some(Lang::TypeScript),
        Some("js") | Some("jsx") | Some("mjs") | Some("cjs") => Some(Lang::TypeScript),
        Some("cs") => Some(Lang::CSharp),
        Some("java") => Some(Lang::Java),
        Some("c" | "cc" | "cpp" | "cxx") => Some(Lang::CCpp),
        _ => None,
    }
}

/// Is this a C/C++ header? No helper retrieves one directly (see
/// [`lang_of_path`]); it reaches the scan through the TUs that include it.
fn is_c_header(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("h" | "hh" | "hpp" | "hxx")
    )
}

/// The source files rvl lists for one helper, and the test material it held
/// back, each repo-relative and forward-slashed, in walk order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct HelperSources {
    files: Vec<String>,
    tests: Vec<String>,
}

/// What each helper in `langs` that reads a list
/// ([`Lang::helper_reads_file_list`]) is given: the files of its language
/// from the shared walk ([`rvl_core::walk`]), so a gitignored, vendored or
/// build file never reaches it. Test material
/// ([`rvl_structure::is_test_material`]) is held back unless `include_tests`.
fn helper_sources(
    root: &Path,
    langs: &[Lang],
    include_tests: bool,
) -> std::collections::BTreeMap<Lang, HelperSources> {
    let mut out: std::collections::BTreeMap<Lang, HelperSources> = langs
        .iter()
        .filter(|l| l.helper_reads_file_list())
        .map(|l| (*l, HelperSources::default()))
        .collect();
    if out.is_empty() {
        return out;
    }
    for path in rvl_core::walk::walker(root).files() {
        let Some(entry) = lang_of_path(&path).and_then(|l| out.get_mut(&l)) else {
            continue;
        };
        let rel = repo_relative(root, &path);
        if !include_tests && rvl_structure::is_test_material(&rel) {
            entry.tests.push(rel);
        } else {
            entry.files.push(rel);
        }
    }
    out
}

/// A helper's `--file-list`: repo-relative paths, each ended by a NUL, in a
/// file of its own. A file and not an argument, because a whole repository's
/// paths overrun the per-argument exec limit ([`MAX_FILES_ARG_BYTES`]), and
/// NUL because a path may hold any other byte. The file is created new, so
/// it is never one that something else owns, and removed on drop.
struct FileList {
    path: PathBuf,
}

impl FileList {
    fn write(files: &[String]) -> std::io::Result<Self> {
        use std::io::Write as _;
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let dir = std::env::temp_dir();
        let (path, file) = loop {
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path = dir.join(format!("rvl-files-{}-{n}", std::process::id()));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(f) => break (path, f),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        };
        let list = FileList { path };
        let mut w = std::io::BufWriter::new(file);
        for f in files {
            w.write_all(f.as_bytes())?;
            w.write_all(b"\0")?;
        }
        w.flush()?;
        Ok(list)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileList {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The candidate list for a reindex, with every TU the index knows to
/// include a listed C/C++ header appended. A caller that names changed files
/// (`index reindex --files`, the background warm behind a commit) names the
/// header, and no scan reads a header's own entry; the packets that a header
/// edit changes live in its TUs' shards.
///
/// A header no indexed TU includes brings in nothing. That is not a gap: a
/// TU with no entry is not reused by the next warm scan either.
fn with_header_dependents(
    index: &rvl_index::PacketIndex,
    mut candidates: Vec<PathBuf>,
) -> anyhow::Result<Vec<PathBuf>> {
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let mut listed: std::collections::HashSet<PathBuf> =
        candidates.iter().map(|c| canon(c)).collect();
    for i in 0..candidates.len() {
        if !is_c_header(&candidates[i]) {
            continue;
        }
        for tu in index.dependents(&candidates[i])? {
            if listed.insert(canon(&tu)) {
                candidates.push(tu);
            }
        }
    }
    Ok(candidates)
}

/// The packets one file's index entry holds: the sites located in the file
/// and, for a C/C++ TU, the sites located in the headers it includes (an
/// inline function's call sits at the header's path, and a header has no
/// entry of its own to carry it). Several TUs that share a header each hold
/// its sites; `merge_on_site_key` reports each once.
fn shard_of(
    rel: &str,
    sites: &[rvl_core::Site],
    includes: Option<&std::collections::HashSet<&str>>,
) -> Vec<rvl_core::Site> {
    sites
        .iter()
        .filter(|s| {
            s.file_path == rel || includes.is_some_and(|i| i.contains(s.file_path.as_str()))
        })
        .cloned()
        .collect()
}

/// The include graph a stream carried, as TU -> the headers it includes.
fn includes_by_tu(
    cfg: &rvl_core::RepoConfig,
) -> std::collections::HashMap<&str, std::collections::HashSet<&str>> {
    cfg.tu_includes
        .iter()
        .map(|t| {
            (
                t.file.as_str(),
                t.includes.iter().map(String::as_str).collect(),
            )
        })
        .collect()
}

/// Split the resolved and no-spec counts by language. The language
/// is the one whose retriever reads the site's file, the same mapping the
/// roll-call's site counts come from; spec identity carries no language, and
/// the file does not need one guessed from a `client_type` namespace.
/// `findings` and `sites` are index-aligned, as `out_doc::build` relies on.
fn lang_coverage(
    findings: &[rvl_propagate::Finding],
    sites: &[rvl_core::Site],
) -> Vec<render::LangCoverage> {
    let mut out: Vec<render::LangCoverage> = Vec::new();
    for (f, s) in findings.iter().zip(sites.iter()) {
        let lang = match lang_of_path(Path::new(&s.file_path)) {
            Some(l) => l.to_string(),
            None => "other".to_string(),
        };
        let i = match out.iter().position(|l| l.lang == lang) {
            Some(i) => i,
            None => {
                out.push(render::LangCoverage {
                    lang,
                    resolved: 0,
                    total: 0,
                    no_spec: 0,
                });
                out.len() - 1
            }
        };
        out[i].total += 1;
        if f.verdict.is_resolved() {
            out[i].resolved += 1;
        } else if f.reason.starts_with("no spec") {
            out[i].no_spec += 1;
        }
    }
    out
}

/// Normalize a repo-relative path for delta comparison: strip a leading `./`
/// and collapse backslashes, so a "./" on one side of the comparison cannot
/// silently drop every finding.
fn normalize_rel(p: &str) -> String {
    p.trim_start_matches("./").replace('\\', "/")
}

/// The changed-file set for `--changed-only`, normalized once.
fn changed_set(changed: &[String]) -> std::collections::BTreeSet<String> {
    changed.iter().map(|f| normalize_rel(f)).collect()
}

/// Is this site's file part of the change under scan?
///
/// Deliberately fails CLOSED on an empty set: a change-scoped run with no
/// changed files reports nothing, rather than falling open to the whole repo
/// while still claiming to be scoped. The opposite bias is how `an earlier change`
/// shipped a vacuous gate -- there the scope argument was misparsed and the
/// gate silently scanned nothing; here the danger is the mirror image, a gate
/// that silently scans everything.
fn site_is_changed(file_path: &str, changed: &std::collections::BTreeSet<String>) -> bool {
    changed.contains(&normalize_rel(file_path))
}

/// A resolved packet stream plus whatever it cost to get one.
/// Markers a file uses to declare itself machine-generated. Matched only in the
/// first few lines, where every generator writes its banner, and matched
/// case-insensitively.
///
/// EVIDENCE, NOT PATH GUESSING. A path rule like "contains /proto/" would
/// misfile a hand-written package legitimately named `proto`, and would miss
/// generated files that live anywhere else. The banner is the generator's own
/// statement about the file.
const GENERATED_MARKERS: &[&str] = &[
    "do not edit",
    "@generated",
    "generated by the protocol buffer compiler",
    "autogenerated",
    "auto-generated",
    "this file is generated",
    "code generated by",
];

/// How much of a file to read looking for a generated-code banner. Generators
/// put it in the first line or two; 2 KiB is generous and bounds the cost.
const GENERATED_HEADER_BYTES: u64 = 2048;

/// Whether `path` declares itself machine-generated in its opening bytes.
fn is_generated_source(path: &Path) -> bool {
    use std::io::Read as _;
    let Ok(f) = std::fs::File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if std::io::BufReader::new(f)
        .take(GENERATED_HEADER_BYTES)
        .read_to_end(&mut buf)
        .is_err()
    {
        return false;
    }
    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    GENERATED_MARKERS.iter().any(|m| head.contains(m))
}

/// Drop packet lines belonging to machine-generated files, returning the
/// filtered stream and the number of distinct files dropped.
///
/// Generated code cannot be acted on: nobody edits it, so a finding there is
/// noise, and counting it as scannable surface makes coverage meaningless.
///
/// The count is returned rather than swallowed because a silent exclusion is
/// indistinguishable from having scanned the files.
fn strip_generated_packets(text: &str, root: &Path) -> (String, usize) {
    let mut decided: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    let mut kept = String::with_capacity(text.len());
    let mut dropped: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for line in text.lines() {
        let file = serde_json::from_str::<serde_json::Value>(line)
            .ok()
            .and_then(|v| {
                v.get("file_path")
                    .and_then(|f| f.as_str())
                    .map(str::to_string)
            });
        if let Some(rel) = file {
            let gen = *decided
                .entry(rel.clone())
                .or_insert_with(|| is_generated_source(&root.join(&rel)));
            if gen {
                dropped.insert(rel);
                continue;
            }
        }
        kept.push_str(line);
        kept.push('\n');
    }
    (kept, dropped.len())
}

/// One language's uninstalled-dependency line, from that language's own
/// repo-scoped record; empty when every declared tree was installed. Called
/// where the stream is still one language's, so COVERAGE can name the lane.
fn dependencies_uninstalled_of(
    lang: &str,
    cfg: &rvl_core::RepoConfig,
) -> Vec<render::DependenciesUninstalled> {
    match cfg.uninstalled_dependency_trees() {
        0 => Vec::new(),
        count => vec![render::DependenciesUninstalled {
            lang: lang.to_string(),
            count,
        }],
    }
}

struct RetrievedStream {
    text: String,
    /// Distinct machine-generated files whose packets were dropped. Reported in
    /// COVERAGE: excluding them silently would read as having scanned them.
    generated_skipped: usize,
    /// `newBuilder*` sites on protobuf message classes the repository's
    /// `.proto` files declare, dropped by the same rule.
    proto_builders_skipped: usize,
    /// Test files each helper declined to read, per language. The
    /// same rule as `generated_skipped`: reported, never silent.
    test_files_skipped: Vec<render::TestFilesSkipped>,
    /// Files each helper parsed only partly, per language.
    parse_incomplete: Vec<render::ParseIncomplete>,
    /// Workspaces whose dependencies were not installed, per language.
    /// The lane scanned, from import syntax alone, and the
    /// report has to say so.
    dependencies_uninstalled: Vec<render::DependenciesUninstalled>,
    /// Set when EVERY detected language failed, so the call-site lane is empty
    /// for a reason the reader must be told. Rendered by the
    /// COVERAGE block, never swallowed.
    total_failure: Option<String>,
    /// Languages that contributed nothing, and why. Reported in COVERAGE; a
    /// skipped language is never silent.
    degraded: Vec<LangDegradation>,
    /// EVERY language seen and what happened to it, including the ones that
    /// ran cleanly and the ones nothing here can read.
    status: Vec<render::LangStatus>,
    /// Which helper file ran per language and how it was found.
    retrievers: Vec<render::RetrieverInfo>,
    /// The retrieval denominator each helper reported, read
    /// off its repo-scoped record. Empty for a helper that does not measure
    /// one.
    retrieval: Vec<rvl_core::RetrievalCensus>,
    /// Languages whose helper read the whole tree, so every walked file of
    /// theirs can seed the packet index: see [`seed_packet_index`].
    seedable: Vec<Lang>,
    /// The test material rvl held back from a helper that read what rvl
    /// listed, repo-relative: seeded into the index as skipped, like the test
    /// files a helper reports skipping itself.
    tests_not_listed: Vec<String>,
}

/// Resolve the packet-stream TEXT feeding the pipeline. With `--retrieved`,
/// that file is read verbatim (the escape hatch). Otherwise rvl detects the
/// languages under `path`, runs each matching helper, and concatenates their
/// stdout.
///
/// A helper that abstains or fails degrades ITS OWN language and no other. See
/// `retrieval_verdict` for when degradation is still fatal.
fn resolve_packet_stream(
    retrieved: Option<&Path>,
    path: &Path,
    strict: bool,
    include_tests: bool,
    hook: bool,
    limits: &budget::Limits,
) -> anyhow::Result<RetrievedStream> {
    if let Some(p) = retrieved {
        let text = std::fs::read_to_string(p)
            .with_context(|| format!("reading --retrieved {}", p.display()))?;
        // The stream's repo-scoped record carries the helper's own count, and
        // a captured stream that skipped files must not scan as a false
        // zero. One language per stream is not guaranteed here, so the lane
        // is named for what it is.
        let cfg = rvl_core::parse_stream(&text).1;
        let dependencies_uninstalled = dependencies_uninstalled_of("retrieved stream", &cfg);
        let parse_incomplete = parse_incomplete_of(None, &cfg);
        let test_files_skipped = match cfg.test_files_skipped {
            0 => Vec::new(),
            count => vec![render::TestFilesSkipped {
                lang: "retrieved stream".to_string(),
                count,
            }],
        };
        return Ok(RetrievedStream {
            text,
            // A prebuilt stream is scanned as given: PATH is ignored on this
            // branch, so there is no root to resolve its files against.
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped,
            parse_incomplete,
            dependencies_uninstalled,
            total_failure: None,
            degraded: Vec::new(),
            // A prebuilt stream says nothing about which helpers ran, so the
            // roll-call stays empty rather than inventing one.
            status: Vec::new(),
            retrievers: Vec::new(),
            // A captured stream carries its census on the same record.
            retrieval: cfg.retrieval,
            // A captured stream may describe another tree, or another
            // revision of this one: it never seeds the index.
            seedable: Vec::new(),
            tests_not_listed: Vec::new(),
        });
    }
    let mut langs = detect_languages(path);
    // A LANGUAGE FOUND ONLY IN TEST MATERIAL IS NOT READ. One
    // fixture under testdata/ used to spawn a whole retriever, or a lookup
    // for a helper nobody installed, and print a degradation line on every
    // scan. Such a language is taken out here, before any helper resolves,
    // and named in the roll-call as skipped: a language silently not scanned
    // is the failure an earlier change exists to prevent. `--include-tests` asks
    // for test material, so it turns the skip off.
    let skipped = if include_tests {
        Vec::new()
    } else {
        test_material_only_languages(path, &langs)
    };
    langs.retain(|l| !skipped.iter().any(|(s, _)| s == l));
    // NO DETECTED LANGUAGE IS NOT AN ERROR. A repository of pure
    // infrastructure -- terraform, workflows, manifests and nothing else --
    // has no source for any retriever to read, so NO helper is needed and
    // there is nothing to fail about.
    //
    // This is the same principle as an earlier change at a third location: a lane's
    // absence may not silence a lane that did not depend on it. Erroring here
    // made a pure-IaC repo unscannable, which is a shape the product will meet
    // constantly.
    if langs.is_empty() {
        return Ok(RetrievedStream {
            text: String::new(),
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            total_failure: None,
            retrievers: Vec::new(),
            retrieval: Vec::new(),
            status: detect_unsupported(path)
                .into_iter()
                .map(|(name, count)| render::LangStatus {
                    lang: name,
                    state: render::LangState::Unsupported,
                    detail: format!("{count} files"),
                })
                .collect(),
            degraded: Vec::new(),
            seedable: Vec::new(),
            tests_not_listed: Vec::new(),
        });
    }
    // A language present ONLY as non-production material (one testdata
    // fixture) never decides whether the scan read any code: its helper being
    // absent still degrades to "not installed" in the loop below and is
    // reported in COVERAGE.
    let production: Vec<Lang> = langs
        .iter()
        .copied()
        .filter(|&l| !language_is_incidental(path, l))
        .collect();
    let name = snapshot_name(path);
    let detected = langs.len();
    let mut combined = String::new();
    let mut generated_skipped = 0usize;
    let mut proto_builders_skipped = 0usize;
    let mut test_files_skipped: Vec<render::TestFilesSkipped> = Vec::new();
    let mut parse_incomplete: Vec<render::ParseIncomplete> = Vec::new();
    let mut dependencies_uninstalled: Vec<render::DependenciesUninstalled> = Vec::new();
    let mut degraded: Vec<LangDegradation> = Vec::new();
    let mut status: Vec<render::LangStatus> = Vec::new();
    let mut retrievers: Vec<render::RetrieverInfo> = Vec::new();
    let mut retrieval: Vec<rvl_core::RetrievalCensus> = Vec::new();
    let mut seedable: Vec<Lang> = Vec::new();
    let mut tests_not_listed: Vec<String> = Vec::new();
    // ONE WALK DECIDES WHAT EVERY HELPER READS. The shared walk honors
    // .gitignore and skips vendored and build trees, and test material is
    // held back here, by one rule, rather than by each helper's own list.
    let mut sources = helper_sources(path, &langs, include_tests);
    for lang in langs {
        // A helper that cannot be FOUND is a degradation of that language too,
        // not a fatal error: an unrelated language's toolchain being absent is
        // exactly the polyglot case this change exists for.
        let helper = match resolve_helper(lang) {
            Ok(h) => h,
            Err(e) => {
                // The helper binary itself is absent. That is a missing
                // prerequisite, not a malfunction, and today it
                // is the NORMAL state: five of the seven helpers are not
                // shipped at all.
                degraded.push(LangDegradation {
                    lang,
                    kind: DegradeKind::NotInstalled,
                    reason: format!("{e:#}"),
                });
                status.push(render::LangStatus {
                    lang: lang.to_string(),
                    state: render::LangState::NotInstalled,
                    detail: format!("{e:#}"),
                });
                continue;
            }
        };
        retrievers.push(render::RetrieverInfo {
            lang: lang.to_string(),
            path: helper.path.display().to_string(),
            source: helper.source.clone(),
            drift: helper_drift(lang, &helper),
        });
        let listed = sources.remove(&lang);
        match run_helper(
            lang,
            &helper,
            path,
            &name,
            &[],
            listed.as_ref().map(|l| l.files.as_slice()),
            false,
            limits,
        )? {
            Ok(out) => {
                // Drop machine-generated files BEFORE counting. Filtering after
                // the roll-call was built left "Java 33744 sites" printed above
                // a total of 9002 -- a report claiming more than the scan has,
                // which is the same defect shape as the RC-057 false negative.
                let (out, gen) = strip_generated_packets(&out, path);
                generated_skipped += gen;
                let (out, builders) = proto_builders::strip_proto_builder_packets(&out, path);
                proto_builders_skipped += builders;
                // The test files rvl held back, plus any the helper declined
                // to read itself, on its repo-scoped record. Read per language HERE,
                // where the stream is still one language's, so COVERAGE can
                // name the lane; the merged stream only knows the total.
                let cfg = rvl_core::parse_stream(&out).1;
                // The dependency state the helper resolved against rides the
                // same record and is read at the same point for the same
                // reason.
                dependencies_uninstalled
                    .extend(dependencies_uninstalled_of(&lang.to_string(), &cfg));
                retrieval.extend(cfg.retrieval.clone());
                parse_incomplete.extend(parse_incomplete_of(Some(lang), &cfg));
                let held_back = listed.map(|l| l.tests).unwrap_or_default();
                let skipped = cfg.test_files_skipped + held_back.len();
                tests_not_listed.extend(held_back);
                if skipped > 0 {
                    test_files_skipped.push(render::TestFilesSkipped {
                        lang: lang.to_string(),
                        count: skipped,
                    });
                }
                // A ZERO here is a real answer, not an absence: the helper ran
                // and found nothing. Counting site packets rather than lines
                // keeps repo_config/retrieval_stats records out of the number.
                let sites = out.matches("\"site_key\"").count();
                // ...unless the helper says part of what it parsed was lost
                // to parse errors: then the count is a floor, not an answer.
                // Same for a Rust workspace rustindex left out for its size,
                // which was not read at all, so its files must not seed the
                // index as read with no sites.
                let too_large = rust_too_large_note(&out);
                if too_large.is_none() {
                    seedable.push(lang);
                }
                let note = incomplete_parse_note(&out).or(too_large);
                status.push(match note {
                    None => render::LangStatus {
                        lang: lang.to_string(),
                        state: render::LangState::Scanned,
                        detail: sites.to_string(),
                    },
                    Some(note) => render::LangStatus {
                        lang: lang.to_string(),
                        state: render::LangState::Partial,
                        detail: format!("{sites} sites, INCOMPLETE: {note}"),
                    },
                });
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&out);
            }
            Err((kind, reason)) => {
                status.push(render::LangStatus {
                    lang: lang.to_string(),
                    state: match kind {
                        DegradeKind::Abstained => render::LangState::Abstained,
                        DegradeKind::NotInstalled => render::LangState::NotInstalled,
                        DegradeKind::Failed => render::LangState::Failed,
                    },
                    detail: reason.clone(),
                });
                degraded.push(LangDegradation { lang, kind, reason })
            }
        }
    }
    for (lang, files) in skipped {
        status.push(render::LangStatus {
            lang: lang.to_string(),
            state: render::LangState::Skipped,
            detail: format!("{files} file{}", if files == 1 { "" } else { "s" }),
        });
    }
    for (name, count) in detect_unsupported(path) {
        status.push(render::LangStatus {
            lang: name,
            state: render::LangState::Unsupported,
            detail: format!("{count} files"),
        });
    }
    // A SCAN THAT CAN READ NO CODE IS A SETUP FAILURE, NOT A VERDICT. Asked
    // after the loop, not before it: a missing interpreter or toolchain is only
    // known once its helper has been tried. A hook scan names a missing tool
    // and never blocks on it.
    if !hook && !allow_missing_helpers() {
        if let Some(why) = unreadable_repo_refusal(&production, &degraded) {
            anyhow::bail!(why);
        }
    }
    let total_failure = retrieval_verdict(detected, &degraded, strict)?;
    refuse_unread_files(strict, &parse_incomplete)?;
    Ok(RetrievedStream {
        text: combined,
        generated_skipped,
        proto_builders_skipped,
        test_files_skipped,
        parse_incomplete,
        dependencies_uninstalled,
        total_failure,
        status,
        degraded,
        retrievers,
        retrieval,
        seedable,
        tests_not_listed,
    })
}

/// What the resolve -> propagate -> triage pipeline hands back: the G1
/// findings and triaged items, the G1 sites they are index-aligned with
/// (server-entry sites are partitioned out), the loaded spec cache so callers
/// can run the G6 config lane against the same specs, and the G2 server-entry
/// lane's control findings and route inventory, whether the commercial tier
/// loaded with an empty API corpus over real call sites, and the protective
/// sites.
type ResolvedScan = (
    Vec<rvl_propagate::Finding>,
    Vec<rvl_triage::TriagedItem>,
    Vec<rvl_core::Site>,
    rvl_spec::SpecCache,
    ServerLane,
    bool,
    // The judgments that graded the scan; the agent lanes read the control
    // of an agent-answered site's class from them.
    Vec<rvl_triage::ClassJudgment>,
    // The protective sites, partitioned out of the G1 list and never judged:
    // `--out` reports them as `protective_sites`.
    Vec<rvl_core::Site>,
    // The rules versions the header printed, for `--out`'s `rules`.
    out_doc::OutRules,
);

/// Did the commercial spec cache load with ZERO API specs while there were
/// call sites to judge? Three conditions, each load-bearing:
///
/// * `commercial_loaded`: the OSS tier ships `apis: []` BY DESIGN (it is
///   vocabulary, never judgment), so an OSS-only install is not this
///   condition and must not be told its cache is broken.
/// * `api_count == 0` on the MERGED cache: what the G1 lane actually runs on.
/// * `call_sites > 0`: with nothing in scope nothing abstained, and a warning
///   over a docs-only commit is noise that teaches people to skip warnings.
fn empty_api_corpus(commercial_loaded: bool, api_count: usize, call_sites: usize) -> bool {
    commercial_loaded && api_count == 0 && call_sites > 0
}

/// The stderr line for [`empty_api_corpus`], in the staleness-note style:
/// what is wrong, what it does to this scan, the lever, and the escalation.
fn empty_api_corpus_warning() -> String {
    format!(
        "warning: the commercial spec cache carries 0 API specs; every API surface will \
         abstain as no_spec. Run `{BIN} sync`; if it persists, the published artifact is \
         empty (report it)."
    )
}

/// The scan: packets + verified specs -> propagation -> triage.
/// Deterministic, no model calls. Undecided outcomes are reported in the
/// coverage section, never promoted to a violation.
/// The deterministic core shared by `scan` and `explain`: load verified specs,
/// parse packets, propagate, triage. Returns the raw findings (for --out and
/// coverage) alongside the triaged items and a `verbose` cache-status line.
/// `verbose` gates the one-line "sites | specs" summary so `explain` stays quiet.
/// Takes the already-resolved packet-stream text (see `resolve_packet_stream`).
#[allow(clippy::too_many_arguments)]
fn resolve_findings(
    store: &CacheStore,
    keyset: &Keyset,
    stream: &str,
    specs_file: Option<&std::path::Path>,
    judgments: Option<&std::path::Path>,
    tiers: TierFilter,
    repo_root: Option<&std::path::Path>,
    // The repository's locked versions, shared with the rendering.
    locked: &Locked,
    verbose: bool,
    progress: &indicatif::ProgressBar,
) -> anyhow::Result<ResolvedScan> {
    let (sites, repo_cfg, skipped) = rvl_core::parse_stream(stream);
    findings_from_sites(
        store, keyset, sites, &repo_cfg, skipped, specs_file, judgments, tiers, repo_root, locked,
        verbose, None, progress,
    )
}

/// Decide which judgments grade this scan: the ones inside the signed cache,
/// or a dev-override file.
///
/// THE DEFAULT IS THE CACHE. Judgments used to come only from `--judgments`,
/// which meant the out-of-the-box scan had nothing to grade findings with:
/// every class landed on `unjudged`, unjudged renders advisory, and the
/// deterministic gate could not fire however serious the finding. The corpus
/// now ships inside the same signed bytes as the specs, so a user who runs
/// `rvl scan .` gets graded, control-mapped, blocking-eligible findings
/// with no flag at all.
///
/// `--judgments` survives as a DEV OVERRIDE and is announced on stderr every
/// time it is used, the same contract `--specs-file` has: a grading layer that
/// did not come out of the signed artifact must never apply silently, because
/// a judgment is the one input that can wedge a commit.
///
/// A cache judgments section that will not parse is a WARNING, not an error.
/// Failing the scan would let one bad publish stop every commit in the fleet;
/// degrading to advisory keeps scans running and keeps every finding visible,
/// which is the floor the triage layer already guarantees. It is loud on
/// stderr so the degradation is seen rather than inferred.
fn resolve_judgments(
    cache_judgments: Option<&serde_json::Value>,
    override_file: Option<&std::path::Path>,
    verbose: bool,
) -> anyhow::Result<Vec<rvl_triage::ClassJudgment>> {
    if let Some(p) = override_file {
        let from_cache = cache_judgments
            .and_then(|v| v.as_array())
            .map_or(0, |a| a.len());
        eprintln!(
            "WARNING: grading with UNVERIFIED judgments from {} (--judgments is a dev override; \
             production scans use the judgments inside the signed cache){}",
            p.display(),
            if from_cache > 0 {
                format!(", REPLACING the {from_cache} judgment(s) the cache carries")
            } else {
                String::new()
            }
        );
        return load_judgments_override(p);
    }
    let Some(raw) = cache_judgments else {
        // An older artifact, or a deployment that publishes no corpus. Silent
        // on stderr and reported in the verbose census below: absence is a
        // valid state, not a fault.
        if verbose {
            println!("judgments 0 (cache carries none; every finding is advisory)");
        }
        return Ok(Vec::new());
    };
    match serde_json::from_value::<Vec<rvl_triage::ClassJudgment>>(raw.clone()) {
        Ok(js) => {
            if verbose {
                println!("judgments {} (from the signed cache)", js.len());
            }
            Ok(js)
        }
        Err(e) => {
            eprintln!(
                "WARNING: the signed cache's judgments section did not parse ({e}); \
                 every finding will be advisory. Run `{BIN} sync` for a newer artifact."
            );
            Ok(Vec::new())
        }
    }
}

/// Read the `--specs-file` override, refusing a file that loads nothing.
///
/// The loader skips keys it does not know, so a file of another shape (a
/// whole cache artifact rather than its specs object) used to load as zero
/// specs and scan on. A file must name at least one spec section and no key
/// outside them; an empty section inside such a file is the author's choice.
/// A key that starts with `_` (`_comment`) is the author's note, not a section.
fn load_specs_override(p: &std::path::Path) -> anyhow::Result<String> {
    let text = std::fs::read_to_string(p)
        .with_context(|| format!("reading --specs-file {}", p.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("--specs-file {} is not JSON", p.display()))?;
    let keys: Vec<&str> = value
        .as_object()
        .map(|o| {
            o.keys()
                .map(String::as_str)
                .filter(|k| !k.starts_with('_'))
                .collect()
        })
        .unwrap_or_default();
    let unknown: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|k| !rvl_spec::SECTIONS.contains(k))
        .collect();
    if value.is_object() && unknown.is_empty() && !keys.is_empty() {
        return Ok(text);
    }
    let loaded = rvl_spec::SpecCache::load(&text).map_or(0, |c| c.len());
    let why = if !value.is_object() {
        "the file is not a JSON object".to_string()
    } else if keys.is_empty() {
        "the file holds no spec section".to_string()
    } else {
        format!("unknown top-level keys: {}", unknown.join(", "))
    };
    anyhow::bail!(
        "--specs-file {} loaded {loaded} specs: {why} (a specs file is an object whose keys are {})",
        p.display(),
        rvl_spec::SECTIONS.join(", ")
    )
}

/// Read the `--judgments` override, refusing a file that yields no judgment:
/// the only shape it takes is a non-empty JSON array of judgments.
fn load_judgments_override(p: &std::path::Path) -> anyhow::Result<Vec<rvl_triage::ClassJudgment>> {
    let text = std::fs::read_to_string(p)
        .with_context(|| format!("reading --judgments {}", p.display()))?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .with_context(|| format!("--judgments {} is not JSON", p.display()))?;
    let why = match value {
        serde_json::Value::Array(a) if !a.is_empty() => {
            // The parse error goes in the message itself: it names the
            // judgment and value at fault, and only the top message prints.
            return serde_json::from_value(serde_json::Value::Array(a))
                .map_err(|e| anyhow::anyhow!("--judgments {}: {e}", p.display()));
        }
        serde_json::Value::Array(_) => "the array is empty".to_string(),
        serde_json::Value::Object(o) if o.is_empty() => "the file is an empty object".to_string(),
        serde_json::Value::Object(o) => format!(
            "unknown top-level keys: {}",
            o.keys().map(String::as_str).collect::<Vec<_>>().join(", ")
        ),
        _ => "the file is not a JSON array".to_string(),
    };
    anyhow::bail!(
        "--judgments {} loaded 0 judgments: {why} (a judgments file is a JSON array of judgments)",
        p.display()
    )
}

/// The load filter `--oss-only` and the configured key select. Without a
/// key nothing commercial loads: a tier or model an earlier keyed install
/// cached stays on disk, unread, until the key is back.
fn tier_filter(oss_only: bool, org_key: &str) -> TierFilter {
    if oss_only {
        TierFilter::OssOnly
    } else if org_key.is_empty() {
        TierFilter::NoKey
    } else {
        TierFilter::Both
    }
}

/// Why a load skipped the commercial artifacts, as the stderr notes say it.
/// None when the filter loads them.
fn commercial_skip_reason(tiers: TierFilter) -> Option<&'static str> {
    match tiers {
        TierFilter::Both => None,
        TierFilter::OssOnly => Some("--oss-only"),
        TierFilter::NoKey => Some("no API key"),
    }
}

/// What a scan without an API key did not load, and how to load it.
fn no_key_note() -> String {
    format!(
        "note: no API key: the commercial spec tier and its judgments were not loaded, so API \
         calls with no open spec are not checked; run `{BIN} login` or set RVL_API_KEY to load them"
    )
}

/// Did this scan skip the commercial tier for want of a key? Not under
/// `--specs-file`, which loads no tier with or without one.
fn keyed_tier_skipped(tiers: TierFilter, specs_file: Option<&std::path::Path>) -> bool {
    tiers == TierFilter::NoKey && specs_file.is_none()
}

/// The pipeline shared by the packet-stream path and the incremental path:
/// verified specs + already-assembled sites -> propagation -> triage. The
/// incremental caller hands its merged (reused + freshly retrieved) sites here
/// directly, skipping `parse_stream`.
/// Also returns the loaded [`rvl_spec::SpecCache`] so callers can run the G6
/// config lane against the SAME specs the code lane used (one signed artifact
/// carries both; loading twice would double the verification and the
/// staleness chatter).
#[allow(clippy::too_many_arguments)]
fn findings_from_sites(
    store: &CacheStore,
    keyset: &Keyset,
    mut sites: Vec<rvl_core::Site>,
    repo_cfg: &rvl_core::RepoConfig,
    skipped: usize,
    specs_file: Option<&std::path::Path>,
    judgments: Option<&std::path::Path>,
    tier_filter: TierFilter,
    repo_root: Option<&std::path::Path>,
    // The repository's locked versions: a call the library bounds by default
    // at the locked version is bounded.
    locked: &Locked,
    verbose: bool,
    // The lines a change-scoped scan's change adds, for the construction
    // rules gated on what a change introduces. None outside such a scan.
    added: Option<&changed::AddedLines>,
    // What this prints goes through it, so a scan's status line does not
    // garble it.
    progress: &indicatif::ProgressBar,
) -> anyhow::Result<ResolvedScan> {
    // The signed artifact carries BOTH halves of the answer: the specs that
    // decide whether a call is bounded, and the judgments that decide what an
    // unbounded one means. They are loaded together because they
    // arrive together, inside one signature.
    let (specs_text, overlay_text, cache_judgments, commercial_loaded, rules) = match specs_file {
        Some(p) => {
            // Dev override. Announced on stderr every time: an unverified
            // spec cache must never load quietly.
            progress.suspend(|| {
                eprintln!(
                    "WARNING: loading UNVERIFIED specs from {} (--specs-file is a dev override; \
                     production scans use the signed cache)",
                    p.display()
                )
            });
            // No envelope was opened, so there are no cache judgments to carry.
            // A dev spec file plus `--judgments` is the full offline pairing.
            // No tier loaded either, so an empty dev file is the author's
            // choice, not an empty publish.
            (
                load_specs_override(p)?,
                None,
                None,
                false,
                out_doc::OutRules::specs_override(),
            )
        }
        None => {
            // Tiered load: the OSS vocabulary baseline plus the
            // commercial judgment lanes when a keyed sync installed them.
            // Either tier alone scans; only BOTH missing is fatal.
            let oss_store = store.subdir_store(rvl_cache::OSS_DIR)?;
            let tiers = rvl_cache::load_tiered(
                store,
                &oss_store,
                keyset,
                &rvl_cache::today_utc(),
                tier_filter,
            );
            // A NARROWED LOAD IS NEVER QUIET. Without the
            // commercial tier nothing grades an API surface, so the ladder
            // reads lighter than the install's real answer. Said on stderr on
            // every run, for the same reason `--specs-file` is: a scan whose
            // inputs were reduced must not look like the ordinary one.
            // Without a key the note is said whether or not a commercial
            // tier is on disk: a keyless scan that never had one still did
            // not load it, and its no-spec sites are not checked. Once per
            // process, so a scan that loads specs twice says it once.
            if tier_filter == TierFilter::NoKey {
                static NO_KEY_NOTE: std::sync::Once = std::sync::Once::new();
                NO_KEY_NOTE.call_once(|| progress.suspend(|| eprintln!("{}", no_key_note())));
            }
            let skipped = match tier_filter {
                TierFilter::NoKey => None,
                t => commercial_skip_reason(t),
            };
            if let Some(why) = skipped {
                progress.suspend(|| {
                    eprintln!(
                        "note: {why}: the commercial tier was not loaded; this scan uses \
                         the OSS vocabulary tier alone, so API surfaces are unjudged and \
                         findings are advisory"
                    )
                });
            }
            for (tier, loaded) in [
                (rvl_cache::Tier::Commercial, &tiers.commercial),
                (rvl_cache::Tier::Oss, &tiers.oss),
            ] {
                let Some(loaded) = loaded else { continue };
                progress.suspend(|| {
                    if let Some(hint) = &loaded.upgrade_hint {
                        eprintln!("{hint}");
                    }
                    // Labeled by tier: both tiers load, and a note
                    // about the stale one must not read as the other's.
                    if let Some(note) = loaded.staleness_line(tier) {
                        eprintln!("{note}");
                    }
                    // Gated by `verbose` (like the sites|specs line below) so
                    // quiet callers such as `explain` and `report --json` keep
                    // stdout clean. Staleness/upgrade hints stay on stderr.
                    if verbose {
                        println!("{}", loaded.summary_line(tier));
                    }
                });
            }
            // Before the no-tier bail, so a CI pin over an empty cache says
            // what it wanted rather than only that nothing loaded.
            progress.suspend(|| autosync::cache_header(&tiers, store.root(), repo_root))?;
            let judgments = tiers.judgments();
            let commercial_loaded = tiers.commercial.is_some();
            let rules = out_doc::OutRules::of(&tiers);
            match tiers.spec_texts()? {
                Some((base, overlay)) => (base, overlay, judgments, commercial_loaded, rules),
                None if tier_filter == TierFilter::OssOnly => anyhow::bail!(
                    "--oss-only needs the OSS tier, and it is not installed or did not \
                     verify: run '{BIN} sync' (the OSS vocabulary tier needs no API key)"
                ),
                None if tier_filter == TierFilter::NoKey && store.is_installed() => {
                    anyhow::bail!(
                        "no API key, so the cached commercial tier is not loaded, and the OSS \
                         tier is not installed or did not verify: run '{BIN} sync' (the OSS \
                         vocabulary tier needs no API key), or set RVL_API_KEY"
                    )
                }
                None => anyhow::bail!(
                    "no spec cache tier loadable: run '{BIN} sync' \
                     (the OSS vocabulary tier needs no API key), or '{BIN} cache import'"
                ),
            }
        }
    };

    // AN EMPTY SITE SET IS NOT AN ERROR. This used to
    // `ensure!(!sites.is_empty())`, which exits 1 -- "the scan could not
    // complete" -- and it fires on the NORMAL case in hook mode: a commit
    // whose changed files carry no retrievable call site. A pre-commit hook
    // that errors on ordinary work gets uninstalled, and what is lost is not
    // this run but every future one.
    //
    // Nothing is given up by proceeding. A genuine retrieval FAILURE is already
    // caught upstream by `retrieval_verdict`, which runs before this point and
    // reports per-language degradation; a malformed stream is
    // already counted as unparseable lines. So by here, empty means "there was
    // nothing to look at" -- a clean result, and the config and structure lanes
    // still have their own findings to report, which the old abort discarded
    // along with everything else.
    //
    // This is the work's recurring confusion inverted: elsewhere absence was
    // reported as success, here it was reported as failure. Both come from
    // collapsing "I found nothing" and "I could not look" into one outcome.
    // REPO EVIDENCE BEATS THE PATH. `scope_of` reads the path
    // and nothing else, so a hatchling build hook and a maintenance script at
    // the repo root both class as Runtime and their unbounded `subprocess`
    // calls block a commit. Stamped here, once, before ANY lane looks at a
    // scope: propagation, triage, the emission lane and `--out` all ask
    // `Site::scope`, so they cannot disagree about where a file lives.
    // ONE ORDER FOR EVERY LANE. A warm scan joins the sites it reuses from
    // the index with the ones it parses again, and a cold one takes them in
    // the helper's order, so the same tree arrives in different orders. An
    // aggregate finding names its first few sites as its location; sorted
    // here, once, it names the same ones on every run.
    sort_sites(&mut sites);
    if let Some(root) = repo_root {
        let dev = devscope::DevScope::detect(root);
        dev.annotate(&mut sites);
        if verbose && !dev.is_empty() {
            progress.suspend(|| {
                println!(
                    "dev scope {} file(s) (declared build hooks / unreferenced root scripts)",
                    dev.len()
                )
            });
        }
    }
    // G2: server-entry records ride the same stream but are
    // judged by their own lane. Partition them out BEFORE propagation so the
    // G1 coverage numbers, the `--out` eval rows, and the shape-only report
    // all stay client-call-only (server-entry surfaces are control-level spec
    // questions, not API-spec mint candidates).
    let (server_sites, sites): (Vec<rvl_core::Site>, Vec<rvl_core::Site>) = sites
        .into_iter()
        .partition(|s| s.site_kind == rvl_core::SITE_KIND_SERVER_ENTRY);
    // Misuse-shape aggregates (an overbroad catch, a discarded error, a
    // blocking call in an async function, an async call never awaited) ride
    // the same stream and are not client-call surfaces. They leave the G1
    // site list here, for the same reasons as the emission points below, and
    // the misuse lane consumes them.
    let (misuse_sites, sites): (Vec<rvl_core::Site>, Vec<rvl_core::Site>) =
        sites.into_iter().partition(|s| s.is_misuse_shape());
    // G4: emission-point aggregates ride the same stream but are
    // NOT client-call surfaces. Partition them out before propagation so they
    // never enter G1 coverage totals, `--out` eval rows, or triage classes;
    // the emission lane consumes them below. (rvl_propagate::propagate also
    // guards on site_kind — defense in depth for other stream consumers.)
    let (emission_sites, sites): (Vec<rvl_core::Site>, Vec<rvl_core::Site>) =
        sites.into_iter().partition(|s| s.is_emission_point());
    // Unsized-construction packets (a pool, queue, cache or whole-body read)
    // ride the same stream and are not client-call surfaces either. Same
    // partition, same reason; the construction-bounds lane consumes them
    // below.
    let (unsized_sites, sites): (Vec<rvl_core::Site>, Vec<rvl_core::Site>) =
        sites.into_iter().partition(|s| s.is_unsized_construction());
    // Protective sites (a rate limiter's decision) are retrieval output for
    // `--out`, judged by no lane. Same partition, so they never enter G1
    // coverage, the eval rows or triage.
    let (protective_sites, sites): (Vec<rvl_core::Site>, Vec<rvl_core::Site>) =
        sites.into_iter().partition(|s| s.is_protective_site());
    let mut cache = rvl_spec::SpecCache::load(&specs_text)?;
    // Commercial tier layered over the OSS baseline: the
    // existing merge policy applies — higher confidence wins, judgment lanes
    // only exist in the overlay, so an upgrade is a config change.
    if let Some(overlay) = &overlay_text {
        cache.merge(rvl_spec::SpecCache::load(overlay)?);
    }
    // The signature verified, the schema matched, the staleness note stayed
    // silent (the artifact was fresh) -- nothing on this path counted the one
    // section the G1 lane runs on. Judged on the merged cache, after the
    // overlay and before the declared bounds (those add ConfigSpecs, never
    // apis). Advisory: the exit code is unchanged, the stderr line is
    // unmissable, and COVERAGE names it below.
    let empty_api_corpus = empty_api_corpus(commercial_loaded, cache.api_count(), sites.len());
    if empty_api_corpus {
        progress.suspend(|| eprintln!("{}", empty_api_corpus_warning()));
    }
    // Out-of-code bound declarations: repo policy in
    // `.revelara.yaml` asserting a bound no retrieval can see (a prod
    // statement_timeout, an infra deadline). Merged as exact-type
    // whole-call this-client ConfigSpecs with the policy provenance; the
    // declaration is committed to the repo, so the audit trail is git.
    if let Some(root) = repo_root {
        let declared =
            waiver::load_declared_bounds(&root.join(".revelara.yaml"), &rvl_cache::today_utc());
        if !declared.is_empty() {
            progress.suspend(|| {
                eprintln!(
                    "applying {} declared bound(s) from .revelara.yaml",
                    declared.len()
                )
            });
            let overlay = rvl_spec::SpecFile {
                apis: vec![],
                scopes: vec![],
                config_keys: vec![],
                server: vec![],
                emissions: vec![],
                construction_bounds: vec![],
                configs: declared
                    .into_iter()
                    .map(|d| rvl_spec::ConfigSpec {
                        type_name: d.client_type,
                        bounds: rvl_spec::Bounds::WholeCall,
                        scope: rvl_spec::Scope::ThisClient,
                        confidence: 1.0,
                        rationale: format!("declared in .revelara.yaml: {}", d.reason),
                        fields: vec![],
                        default_bound: rvl_spec::DefaultBound::Unknown,
                        unbounded_sentinels: vec![],
                        declared: true,
                        family: None,
                    })
                    .collect(),
                decorators: vec![],
                misuse_shapes: vec![],
                control_factors: vec![],
            };
            cache.merge(rvl_spec::SpecCache::from_file(overlay));
        }
    }
    let served = cache.served_bound(repo_cfg);
    let client = cache.client_bound_by_family(repo_cfg);
    let default_limit = repo_root.map_or(Some(budget::DEFAULT_LIBRARY_DEFAULT_LIMIT), |root| {
        budget::library_default_limit(root)
    });
    let findings = rvl_propagate::propagate_all(
        &sites,
        &cache,
        &served,
        &client,
        &|spec, file| locked.default_for(spec, file),
        default_limit,
    );
    let server = ServerLane {
        findings: rvl_propagate::server_entry::evaluate(&server_sites, &cache),
        routes: rvl_propagate::probe_handler::route_handlers(&server_sites, &sites),
    };

    if verbose {
        let server_note = if server_sites.is_empty() {
            String::new()
        } else {
            format!(" | server-entry {}", server_sites.len())
        };
        progress.suspend(|| {
            println!(
                "sites {}{server_note} | specs {} | unparseable lines {skipped}",
                sites.len(),
                cache.len()
            )
        });
    }

    // Triage: collapse violations into reader-facing classes. Unjudged classes
    // still surface; they are never dropped.
    let judgments =
        progress.suspend(|| resolve_judgments(cache_judgments.as_ref(), judgments, verbose))?;
    // Key each verdict on the site's UNIQUE site_key (not the finding's
    // file:line site_id, which collides on chained calls), so triage rematches
    // it to the right call and labels the finding correctly.
    // findings are index-aligned with sites (propagate_all maps 1:1).
    let verdict_rows: Vec<(String, rvl_core::Verdict, String)> = findings
        .iter()
        .zip(sites.iter())
        .map(|(f, s)| (s.site_key(), f.verdict, f.reason.clone()))
        .collect();
    // Every violation propagation decides is a missing bound in time, so a
    // class no judgment covers still names that control.
    let mut items =
        rvl_triage::triage_checking(&sites, &verdict_rows, &judgments, rvl_propagate::CONTROL);
    // Misuse lane: error-handling and async shapes, one advisory item per
    // class and control, keyed `misuse.<class>`. With no misuse spec in the
    // cache the lane judges nothing.
    items.extend(misuse_items(&misuse_sites, cache.misuse_specs()));
    // Emission lane (G4): judge the emission inventory against RC-027/RC-046/
    // RC-061 with the cache's emission specs. Only violations surface, as
    // triage items keyed `emission.RC-XXX` — the same waiver/suppress surface
    // every other finding uses. Advisory by construction (severity is never
    // "high"): an observability gap warrants a conversation, not a blocked
    // commit.
    items.extend(emission_items(
        &sites,
        &emission_sites,
        cache.emission_specs(),
    ));
    // Construction-bounds lane: a pool, queue, cache or whole-body read
    // built with no bound in scope. Violations only, advisory, keyed
    // `unsized.<class>`. With no construction-bound spec in the cache the
    // lane judges nothing.
    items.extend(unsized_items(
        &unsized_sites,
        cache.construction_bound_specs(),
    ));
    // Construction rules: a call site that is wrong for what it builds (a TLS
    // config that skips verification, a DES cipher, a literal password in a
    // DSN), judged by config-key specs. Violations only, keyed
    // `construction.<rule key>`. The site keeps its deadline verdict too.
    items.extend(construction_items(&sites, &cache, added, repo_root));
    Ok((
        findings,
        items,
        sites,
        cache,
        server,
        empty_api_corpus,
        judgments,
        protective_sites,
        rules,
    ))
}

/// Map misuse-lane violations into triage items. The class key is (`misuse`,
/// class), so the ladder renders `misuse.discarded_error — <why>` and a
/// waiver or `rvl suppress` matches on `misuse.discarded_error`. The control
/// and the severity come from the spec that judged the shape. `site_count` is
/// every occurrence, not the capped evidence, so the exposure tier is true.
fn misuse_items(
    misuse_sites: &[rvl_core::Site],
    specs: &[rvl_spec::MisuseSpec],
) -> Vec<rvl_triage::TriagedItem> {
    rvl_misuse::evaluate(misuse_sites, specs)
        .into_iter()
        .map(|f| rvl_triage::TriagedItem {
            class: rvl_triage::ClassKey {
                client_type: "misuse".into(),
                framework_type: String::new(),
                method: f.class,
                reason: f.reason,
                scope: "runtime".into(),
            },
            disposition: "surface".into(),
            severity: f.severity.to_string(),
            fix: f.fix,
            control: f.control,
            shadow_severity: String::new(),
            provenance: Default::default(),
            site_count: f.occurrences,
            example_sites: f.evidence.into_iter().take(3).collect(),
            sites: f.sites,
            gate_exempt: false,
        })
        .collect()
}

/// Map construction-bounds violations into triage items. The class key is
/// (`unsized`, class), so the ladder renders `unsized.pool — <why>` and a
/// waiver or `rvl suppress` matches on `unsized.pool`. The control comes from
/// the spec that judged the construction.
fn unsized_items(
    unsized_sites: &[rvl_core::Site],
    specs: &[rvl_spec::ConstructionBoundSpec],
) -> Vec<rvl_triage::TriagedItem> {
    rvl_bounds::evaluate(unsized_sites, specs)
        .into_iter()
        .filter(|f| f.verdict == rvl_core::Verdict::Violates)
        .map(|f| rvl_triage::TriagedItem {
            class: rvl_triage::ClassKey {
                client_type: "unsized".into(),
                framework_type: String::new(),
                method: f.class,
                reason: f.reason,
                scope: "runtime".into(),
            },
            disposition: "surface".into(),
            severity: f.severity.to_string(),
            fix: f.fix,
            site_count: f.evidence.len().max(1),
            example_sites: f.evidence.iter().take(3).cloned().collect(),
            sites: f.evidence,
            control: f.control,
            shadow_severity: String::new(),
            provenance: Default::default(),
            gate_exempt: false,
        })
        .collect()
}

/// Map construction-rule violations into triage items, one per (rule key,
/// rule phrase), as the config lane groups its classes. The class key is
/// (`construction`, rule key), so the ladder renders
/// `construction.database/sql.Open(arg1) — does not match
/// no_literal_credential` and a waiver matches on `construction.<key>`. Like a
/// config class, a rule with no judged severity is unjudged and never blocks.
///
/// A rule's gate ([`rvl_config::construction::Gate`]) decides what else may
/// block. Under `introduced`, an unconditional violation at a line `added`
/// says the change adds is a class of its own, "introduced by this change",
/// whose row names the fix and the waiver; every other violation of the rule,
/// and all of them when `added` is None (no change-scoped scan), is shown and
/// exempt from the gate. An opt-out behind an option is already `medium`.
///
/// Under `service`, the rule blocks what `introduced` blocks, and when
/// `repo_root` reads as a service ([`rvl_structure::repo_kind`]) every other
/// violation at severity `high` too, as a class whose row says what the
/// repository was read as a service from. The tree is read only when such a
/// rule has a violation.
fn construction_items(
    sites: &[rvl_core::Site],
    specs: &rvl_spec::SpecCache,
    added: Option<&changed::AddedLines>,
    repo_root: Option<&std::path::Path>,
) -> Vec<rvl_triage::TriagedItem> {
    use rvl_config::construction::Gate;
    let kind = std::cell::OnceCell::new();
    let service = || {
        kind.get_or_init(|| {
            repo_root
                .map(rvl_structure::repo_kind)
                .filter(|k| k.kind == rvl_structure::RepoKind::Service)
        })
        .as_ref()
    };
    let introduced = |f: &rvl_config::construction::SiteFinding| {
        let Some((file, line)) = f.site.rsplit_once(':') else {
            return false;
        };
        f.severity == "high"
            && added.is_some_and(|a| line.parse().is_ok_and(|l| a.contains(file, l)))
    };
    let mut classes: std::collections::BTreeMap<(String, String), (bool, Vec<_>)> =
        Default::default();
    for f in rvl_config::construction::evaluate(sites, specs) {
        if f.verdict != rvl_core::Verdict::Violates {
            continue;
        }
        let phrase = config_lane::rule_phrase(&f.reason);
        let (rule, exempt) = match rvl_config::construction::gate(specs, &f.key) {
            Gate::Severity => (phrase.to_string(), false),
            Gate::Introduced | Gate::Service if introduced(&f) => {
                (introduced_reason(&f, phrase), false)
            }
            Gate::Service
                if f.severity == "high"
                    && f.site
                        .rsplit_once(':')
                        .is_some_and(|(file, _)| rvl_structure::in_service_code(file))
                    && service().is_some() =>
            {
                (service_reason(&f, phrase, service().unwrap()), false)
            }
            Gate::Introduced | Gate::Service | Gate::Advisory => (phrase.to_string(), true),
        };
        let class = classes.entry((f.key.clone(), rule)).or_default();
        class.0 = exempt;
        class.1.push(f);
    }
    classes
        .into_iter()
        .map(|((key, rule), (gate_exempt, found))| {
            let first = &found[0];
            rvl_triage::TriagedItem {
                class: rvl_triage::ClassKey {
                    client_type: rvl_config::construction::FORMAT.into(),
                    framework_type: String::new(),
                    method: key,
                    reason: rule,
                    scope: "runtime".into(),
                },
                disposition: if first.severity.is_empty() {
                    "unjudged".into()
                } else {
                    "surface".into()
                },
                severity: first.severity.clone(),
                fix: first.fix.clone(),
                control: first.control.clone(),
                shadow_severity: String::new(),
                provenance: Default::default(),
                site_count: found.len(),
                example_sites: found.iter().take(3).map(|f| f.site.clone()).collect(),
                sites: found.iter().map(|f| f.site.clone()).collect(),
                gate_exempt,
            }
        })
        .collect()
}

/// The reason of a violation a change introduces, which is its ladder row:
/// what it is, the fix, and the `.revelara.yaml` waiver that accepts it.
fn introduced_reason(f: &rvl_config::construction::SiteFinding, phrase: &str) -> String {
    format!(
        "introduced by this change ({phrase}); fix: {}; or waive it under scanner.waivers \
         in .revelara.yaml: {{matcher: \"{}.{}\", paths: [\"<file glob>\"], reason: \"<why>\"}}",
        f.fix,
        rvl_config::construction::FORMAT,
        f.key
    )
}

/// The reason of a violation that blocks because the repository is a
/// service: what it is, what the repository was read as a service from, the
/// fix and the waiver.
fn service_reason(
    f: &rvl_config::construction::SiteFinding,
    phrase: &str,
    kind: &rvl_structure::RepoKindFacts,
) -> String {
    format!(
        "in a service ({phrase}; read as a service from {}); fix: {}; or waive it under \
         scanner.waivers in .revelara.yaml: {{matcher: \"{}.{}\", paths: [\"<file glob>\"], \
         reason: \"<why>\"}}",
        kind.evidence.join(", "),
        f.fix,
        rvl_config::construction::FORMAT,
        f.key
    )
}

#[cfg(test)]
mod construction_gate_tests {
    use super::*;
    use rvl_spec::{SpecCache, SpecFile};

    const SKIP: &str = "crypto/tls.Config.InsecureSkipVerify(InsecureSkipVerify)";

    /// The construction rules, with `gate` on the TLS-verification rule.
    fn specs(gate: &str) -> SpecCache {
        let text = include_str!("../../rvl-config/testdata/construction_rules.json");
        let mut file: SpecFile = serde_json::from_str(text).unwrap();
        for k in file.config_keys.iter_mut().filter(|k| k.key == SKIP) {
            k.gate = gate.into();
        }
        SpecCache::from_file(file)
    }

    /// `InsecureSkipVerify: true` at `tls.go:<line>`, in the given literal
    /// and under the given guard.
    fn skip(line: u32, snippet: &str, guard: &str) -> rvl_core::Site {
        serde_json::from_value(serde_json::json!({
            "file_path": "tls.go", "line_number": line, "client_type": "crypto/tls.Config",
            "func": "InsecureSkipVerify", "symbol": "dial", "snippet": snippet, "guard": guard,
            "const_args": [{"index": 0, "name": "InsecureSkipVerify", "value": "true",
                            "how": "literal"}],
        }))
        .unwrap()
    }

    const BARE: &str = "&tls.Config{InsecureSkipVerify: true}";

    fn ladder(
        sites: &[rvl_core::Site],
        gate: &str,
        added: Option<&changed::AddedLines>,
    ) -> Vec<render::Finding> {
        in_repo(sites, gate, added, None)
    }

    fn in_repo(
        sites: &[rvl_core::Site],
        gate: &str,
        added: Option<&changed::AddedLines>,
        root: Option<&std::path::Path>,
    ) -> Vec<render::Finding> {
        let specs = specs(gate);
        triage_to_findings(
            &construction_items(sites, &specs, added, root),
            Some(&specs),
            &Locked::new(root),
        )
    }

    /// A repository with the given files.
    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (path, text) in files {
            let p = dir.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        dir
    }

    const SERVER: &str = "package main\n\nfunc main() { http.ListenAndServe(\":8080\", nil) }\n";
    const DEPLOYMENT: &str = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n";

    fn blocking(findings: &[render::Finding]) -> Vec<&render::Finding> {
        findings
            .iter()
            .filter(|f| render::classify(f) == render::Section::Blocking)
            .collect()
    }

    #[test]
    fn an_introduced_unconditional_skip_blocks_and_names_the_fix_and_the_waiver() {
        let sites = [skip(7, BARE, ""), skip(30, BARE, "")];
        let added = changed::AddedLines::of("tls.go", &[7]);
        let found = ladder(&sites, "introduced", Some(&added));
        let blocks = blocking(&found);
        assert_eq!(blocks.len(), 1, "{found:#?}");
        let b = blocks[0];
        assert_eq!((b.site.as_str(), b.site_count), ("tls.go:7", 1));
        assert_eq!(b.class_rule, format!("construction.{SKIP}"));
        for part in [
            "introduced by this change (equal to true)",
            "fix: verify the peer",
            "scanner.waivers",
            &format!("matcher: \"construction.{SKIP}\""),
        ] {
            assert!(b.description.contains(part), "{part}: {}", b.description);
        }
        // The skip that was already at the base: shown, at its severity, and
        // advisory.
        let old: Vec<_> = found.iter().filter(|f| f.site == "tls.go:30").collect();
        assert_eq!(old.len(), 1, "{found:#?}");
        assert_eq!(old[0].severity, "high");
        assert_eq!(render::classify(old[0]), render::Section::Advisory);
    }

    #[test]
    fn a_gated_rule_is_advisory_outside_a_change_scoped_scan_or_at_a_line_it_did_not_add() {
        let sites = [skip(7, BARE, "")];
        for added in [None, Some(changed::AddedLines::of("tls.go", &[8]))] {
            let found = ladder(&sites, "introduced", added.as_ref());
            assert!(blocking(&found).is_empty(), "{added:?}: {found:#?}");
            assert_eq!(found.len(), 1, "still shown: {found:#?}");
        }
        // A gate this binary does not know never blocks, introduced or not.
        let added = changed::AddedLines::of("tls.go", &[7]);
        let found = ladder(&sites, "on-review", Some(&added));
        assert!(blocking(&found).is_empty(), "{found:#?}");
        // With no gate the rule blocks by its severity, as before.
        assert_eq!(blocking(&ladder(&sites, "", None)).len(), 1);
    }

    #[test]
    fn an_introduced_opt_out_or_re_verified_skip_does_not_block() {
        let reverified = "&tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: verify}";
        let sites = [skip(7, BARE, "opts.Insecure"), skip(9, reverified, "")];
        let added = changed::AddedLines::of("tls.go", &[7, 9]);
        let found = ladder(&sites, "introduced", Some(&added));
        assert!(blocking(&found).is_empty(), "{found:#?}");
        // The opt-out is an advisory row; the re-verified config no finding.
        assert_eq!(found.len(), 1, "{found:#?}");
        assert_eq!(found[0].site, "tls.go:7");
        assert_eq!(found[0].severity, "medium");
    }

    #[test]
    fn under_the_service_gate_an_existing_unconditional_skip_blocks_in_a_service() {
        let dir = tree(&[("cmd/api/main.go", SERVER), ("deploy/api.yaml", DEPLOYMENT)]);
        let sites = [skip(7, BARE, ""), skip(9, BARE, "opts.Insecure")];
        for added in [None, Some(changed::AddedLines::of("tls.go", &[1]))] {
            let found = in_repo(&sites, "service", added.as_ref(), Some(dir.path()));
            let blocks = blocking(&found);
            assert_eq!(blocks.len(), 1, "{added:?}: {found:#?}");
            assert_eq!(blocks[0].site, "tls.go:7");
            for part in [
                "in a service (equal to true; read as a service from \
                 Kubernetes workload: deploy/api.yaml, server entry point: cmd/api/main.go)",
                "fix: verify the peer",
                &format!("matcher: \"construction.{SKIP}\""),
            ] {
                assert!(
                    blocks[0].description.contains(part),
                    "{part}: {}",
                    blocks[0].description
                );
            }
            // The opt-out behind an option stays advisory in a service too.
            let opt: Vec<_> = found.iter().filter(|f| f.site == "tls.go:9").collect();
            assert_eq!(opt.len(), 1, "{found:#?}");
            assert_eq!(render::classify(opt[0]), render::Section::Advisory);
        }
    }

    /// A service's own CLI inspects a peer on purpose: its skip is not in the
    /// service.
    #[test]
    fn under_the_service_gate_an_existing_skip_in_the_services_cli_does_not_block() {
        let dir = tree(&[("cmd/api/main.go", SERVER), ("deploy/api.yaml", DEPLOYMENT)]);
        let mut cli = skip(7, BARE, "");
        cli.file_path = "cli/cmd/identity.go".into();
        let found = in_repo(&[cli], "service", None, Some(dir.path()));
        assert!(blocking(&found).is_empty(), "{found:#?}");
        assert_eq!(found.len(), 1, "{found:#?}");
    }

    #[test]
    fn under_the_service_gate_a_tool_or_an_unread_repo_blocks_only_what_a_change_adds() {
        let tool = tree(&[
            ("README.md", "A fast intranet vulnerability scanner."),
            ("main.go", SERVER),
            ("deploy/api.yaml", DEPLOYMENT),
        ]);
        let library = tree(&[("dial.go", "package dial\n")]);
        let sites = [skip(7, BARE, ""), skip(30, BARE, "")];
        let added = changed::AddedLines::of("tls.go", &[7]);
        for root in [Some(tool.path()), Some(library.path()), None] {
            let found = in_repo(&sites, "service", None, root);
            assert!(blocking(&found).is_empty(), "{root:?}: {found:#?}");
            let found = in_repo(&sites, "service", Some(&added), root);
            let blocks = blocking(&found);
            assert_eq!(blocks.len(), 1, "{root:?}: {found:#?}");
            assert!(
                blocks[0].description.contains("introduced by this change"),
                "{found:#?}"
            );
            assert_eq!(blocks[0].site, "tls.go:7");
        }
    }

    #[test]
    fn a_waiver_clears_an_introduced_skip() {
        let added = changed::AddedLines::of("tls.go", &[7]);
        let mut found = ladder(&[skip(7, BARE, "")], "introduced", Some(&added));
        let waivers = [waiver::Waiver {
            rule: format!("construction.{SKIP}"),
            paths: vec!["tls.go".into()],
            expires: String::new(),
            reason: "dials its own loopback listener".into(),
        }];
        for f in &mut found {
            f.suppressed = waiver::is_waived(
                &f.class_rule,
                waiver::site_path(&f.site),
                &waivers,
                "2026-10-30",
            );
        }
        assert!(blocking(&found).is_empty(), "{found:#?}");
    }
}

/// Map emission-lane violations into triage items. The class key is
/// (`emission`, control code), so the ladder renders `emission.RC-XXX — <why>`
/// and `.revelara.yaml` waivers / `rvl suppress` match on
/// `emission.RC-XXX` like any other class rule.
fn emission_items(
    call_sites: &[rvl_core::Site],
    emission_sites: &[rvl_core::Site],
    specs: &[rvl_spec::EmissionSpec],
) -> Vec<rvl_triage::TriagedItem> {
    rvl_emission::evaluate(call_sites, emission_sites, specs)
        .into_iter()
        .filter(|f| f.verdict == rvl_core::Verdict::Violates)
        .map(|f| rvl_triage::TriagedItem {
            class: rvl_triage::ClassKey {
                client_type: "emission".into(),
                framework_type: String::new(),
                method: f.control.to_string(),
                // The control name leads so the ladder line reads
                // "emission.RC-046 — distributed tracing: <why>".
                reason: format!("{}: {}", f.control_name, f.reason),
                scope: "runtime".into(),
            },
            disposition: "surface".into(),
            severity: f.severity.to_string(),
            fix: f.fix,
            control: f.control.to_string(),
            shadow_severity: String::new(),
            provenance: Default::default(),
            site_count: f.evidence.len().max(1),
            example_sites: f.evidence.iter().take(3).cloned().collect(),
            sites: f.evidence,
            gate_exempt: false,
        })
        .collect()
}

// --- G5 content lane: language-agnostic secret scanning, RC-043 ---
//
// A pure-Rust in-process lane (crates/rvl-content), not an external helper:
// content-pattern scanning needs no language toolchain, so the helper model's
// per-target packaging cost buys nothing here. Content findings ride the same
// packet schema (`client_type` "secret", `method` = rule id, snippet = masked
// preview ONLY) and the same triage/waiver/render machinery, but they are kept
// OUT of the spec-lane plumbing on purpose: never in coverage totals (they are
// not API surfaces), never in `--out` eval rows (the eval harness scores spec
// verdicts), and never in the shape-only report (their sites carry file paths,
// which the report contract forbids).

/// The control every content-lane secret finding maps to: RC-043, centralized
/// secret management. The judgment layer owns control mapping; the content
/// lane's judgments are built in, so its findings are born mapped.
const SECRETS_CONTROL: &str = "RC-043";

/// Fix guidance, from RC-043's remediation: an exposed secret is compromised
/// the moment it is committed, so rotation is part of the fix, not an option.
const SECRETS_FIX: &str = "remove the secret from source, rotate it immediately, and load it \
     from a centralized secret manager (RC-043)";

/// Fix guidance for a weak password: it is guessable whether or not it leaked,
/// so the fix is a stronger one as well as a safer place to keep it.
const WEAK_SECRET_FIX: &str = "rotate it to a strong password, and store it in a secret store \
     instead of source (RC-043)";

/// Built-in class judgments for content findings, one per rule x scope class.
/// Token shapes are high severity (blocking) everywhere except test support,
/// where a planted fixture credential is the common case; a weak password is
/// high in runtime code only; the generic entropy rule stays medium
/// (advisory) everywhere because shape alone is weak evidence. `verdict` is
/// always `surface`: a matched secret is never spam. One judgment covers a
/// whole rule, so a rule is judged weak only when all its findings are: a
/// rule with weak and strong findings gets the strong grade, whatever their
/// order.
fn content_judgments(findings: &[rvl_content::ContentFinding]) -> Vec<rvl_triage::ClassJudgment> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for f in findings {
        if !seen.insert((f.rule_id.clone(), f.severity.clone())) {
            continue;
        }
        let weak = findings
            .iter()
            .filter(|g| g.rule_id == f.rule_id)
            .all(|g| g.class == rvl_content::CredentialClass::WeakLiteral);
        for scope in [
            "runtime",
            "migration",
            "test_support",
            "dev_only",
            "backfill",
        ] {
            let severity = if scope == "test_support"
                || f.severity != "high"
                || (weak && scope != "runtime")
            {
                "medium"
            } else {
                "high"
            };
            out.push(rvl_triage::ClassJudgment {
                api: format!("secret.{}", f.rule_id),
                scope: scope.to_string(),
                verdict: "surface".to_string(),
                severity: severity.to_string(),
                fix: if weak { WEAK_SECRET_FIX } else { SECRETS_FIX }.to_string(),
                control: SECRETS_CONTROL.to_string(),
                shadow_severity: String::new(),
                provenance: Default::default(),
            });
        }
    }
    out
}

/// Run the content lane over `path` and triage its findings into ladder items.
/// Verdicts are pre-decided (`Violates`): a content-pattern match IS the
/// evidence, there is no spec question to propagate. The waiver key downstream
/// is the class rule `secret.<rule_id>`, so `rvl suppress` and hand-written
/// `.revelara.yaml` waivers work unchanged. Also returns the lines the lane
/// judged safe, for `--verbose`. Given `only`, it reads those files alone.
fn content_items(
    path: &Path,
    only: Option<&std::collections::BTreeSet<String>>,
) -> (Vec<rvl_triage::TriagedItem>, rvl_content::SafeCounts) {
    let rvl_content::ContentScan { findings, safe } = match only {
        Some(files) => rvl_content::scan_files(path, &files.iter().collect::<Vec<_>>()),
        None => rvl_content::scan_root(path),
    };
    if findings.is_empty() {
        return (Vec::new(), safe);
    }
    let sites = rvl_content::to_sites(&findings, &snapshot_name(path));
    let rows: Vec<(String, rvl_core::Verdict, String)> = sites
        .iter()
        .zip(findings.iter())
        .map(|(s, f)| {
            (
                s.site_key(),
                rvl_core::Verdict::Violates,
                f.description.clone(),
            )
        })
        .collect();
    (
        rvl_triage::triage(&sites, &rows, &content_judgments(&findings)),
        safe,
    )
}

/// The `--verbose` line: how many credential-shaped lines the content lane
/// judged safe, by class, e.g. "14 credential-shaped lines judged safe: 9
/// references, 3 templates, 2 placeholders". A class with none is left out.
fn safe_counts_line(safe: &rvl_content::SafeCounts) -> String {
    let plural = |n: usize, word: &str| {
        if n == 1 {
            format!("{n} {word}")
        } else {
            format!("{n} {word}s")
        }
    };
    let parts: Vec<String> = safe
        .by_class()
        .iter()
        .filter(|(_, n)| *n > 0)
        .map(|(class, n)| plural(*n, class.as_str()))
        .collect();
    let head = format!(
        "{} judged safe",
        plural(safe.total(), "credential-shaped line")
    );
    if parts.is_empty() {
        head
    } else {
        format!("{head}: {}", parts.join(", "))
    }
}

/// Resolve the color decision, honoring `--color` then NO_COLOR and a non-tty
/// stdout. An unrecognized `--color` value falls back to auto.
fn stdout_color(mode: Option<&str>) -> bool {
    let mode = match mode {
        Some("always") => render::ColorMode::Always,
        Some("never") => render::ColorMode::Never,
        _ => render::ColorMode::Auto,
    };
    mode.resolve(
        std::env::var_os("NO_COLOR").is_some(),
        std::io::stdout().is_terminal(),
    )
}

/// The decision-model lane, when `.revelara.yaml` turns it on: after the
/// deterministic lanes, inside what is left of the scan budget and
/// `scanner.decision_model_budget`. A `held` scan (a hook, `--changed-only`)
/// holds the model to the default budget whatever the setting says: those
/// run on every commit or push.
#[allow(clippy::too_many_arguments)]
fn decision_lane(
    store: &CacheStore,
    keyset: &Keyset,
    tiers: TierFilter,
    path: &Path,
    findings: &[rvl_propagate::Finding],
    sites: &[rvl_core::Site],
    specs: &rvl_spec::SpecCache,
    // The time left in the scan budget; `None` when there is none.
    left: Option<std::time::Duration>,
    held: bool,
    progress: &indicatif::ProgressBar,
) -> Option<decision::LaneOutput> {
    let cfg = progress.suspend(|| decision::enabled(path))?;
    // The model is commercial: it loads only where the commercial tier does.
    if let Some(why) = commercial_skip_reason(tiers) {
        progress.suspend(|| {
            eprintln!(
                "note: {why}: the decision model was not loaded; its lane does not run \
                 on this scan"
            )
        });
        return Some(decision::not_run(format!(
            "{why}: the decision model loads only with the commercial tier"
        )));
    }
    let budget = model_budget(&cfg, held, left);
    Some(decision::run(
        &cfg,
        path,
        store.root(),
        keyset,
        findings,
        sites,
        specs,
        budget,
        progress,
    ))
}

/// The decision-model lane when a hook scan's budget ran out before it
/// started: reported as not run, when the repo turned it on.
fn decision_lane_not_started(
    path: &Path,
    progress: &indicatif::ProgressBar,
) -> Option<decision::LaneOutput> {
    progress.suspend(|| decision::enabled(path))?;
    Some(decision::not_run(
        "the scan budget ran out before the decision model started".to_string(),
    ))
}

/// The end-of-scan rule at wall time `elapsed`: a hook scan past its budget
/// counts as cut by it, exactly as a cut retrieval does. Returns whether the
/// scan was cut and, when it read its code and still ran over, the step it ran
/// over in. A cut retrieval names itself in COVERAGE, so it names no step.
fn end_of_scan(
    steps: &budget::Steps,
    retrieval_cut: bool,
    elapsed: std::time::Duration,
) -> (bool, Option<&'static str>) {
    let overran = steps.overran(elapsed).filter(|_| !retrieval_cut);
    (retrieval_cut || overran.is_some(), overran)
}

/// `--strict` refuses a hook scan that ran past its budget, as it refuses one
/// whose retrieval the budget cut.
fn refuse_overrun(
    strict: bool,
    limits: &budget::Limits,
    overran: Option<&str>,
) -> anyhow::Result<()> {
    if let (true, Some(step)) = (strict, overran) {
        let budget = limits
            .budget()
            .map_or_else(|| "the scan budget".to_string(), |c| c.to_string());
        anyhow::bail!("{budget} ran out in {step}; --strict refuses a partial answer");
    }
    Ok(())
}

/// The decision model's budget: `scanner.decision_model_budget`, held to the
/// default under a hook or `--changed-only`, inside what is left of the scan
/// budget.
fn model_budget(
    cfg: &rvl_model::ModelConfig,
    held: bool,
    remaining: Option<std::time::Duration>,
) -> std::time::Duration {
    let own = if held {
        cfg.budget.min(rvl_model::DEFAULT_BUDGET)
    } else {
        cfg.budget
    };
    remaining.map_or(own, |r| r.min(own))
}

#[allow(clippy::too_many_arguments)]
fn run_scan(
    store: &CacheStore,
    keyset: &Keyset,
    index_dir: &std::path::Path,
    state_path: &std::path::Path,
    path: &std::path::Path,
    retrieved: Option<&std::path::Path>,
    specs_file: Option<&std::path::Path>,
    judgments: Option<&std::path::Path>,
    tiers: TierFilter,
    out: Option<&std::path::Path>,
    color: Option<&str>,
    strict: bool,
    include_tests: bool,
    blend: bool,
    // Run under `--hook`: the scan budget bounds the whole scan.
    hook: bool,
    limits: budget::Limits,
    verbose: bool,
) -> anyhow::Result<ExitCode> {
    let start = std::time::Instant::now();
    let progress = progress::scan();
    // The full path treats "no language detected" as a clean pass too,
    // so it wants the same root guarantee as the incremental
    // one: an unreadable tree must not render as "commit clean". Overlaps
    // `scan_preflight`'s is_dir() check on the `scan` dispatch, deliberately —
    // this one also catches a directory that exists but cannot be opened, and
    // costs one stat. Skipped for `--retrieved`, where PATH is ignored
    // entirely and the packet stream is the input.
    if retrieved.is_none() {
        ensure_scannable_root(path)?;
    }
    // Content lane first: it is language-agnostic, so it must not depend on
    // the language pipeline having anything to do. With `--retrieved` the scan
    // is an escape-hatch replay of a prebuilt stream, possibly from another
    // tree entirely, so scanning PATH's content would mix two repos: skip.
    let citems = if retrieved.is_none() {
        let (items, safe) = content_items(path, None);
        if verbose {
            progress.suspend(|| eprintln!("{}", safe_counts_line(&safe)));
        }
        items
    } else {
        Vec::new()
    };
    // A repo with no supported languages but WITH content findings (an
    // .env/terraform tree) still gets a scan: the ladder is the content lane
    // alone and coverage reports zero API surfaces. Without content findings
    // the original fail-closed guidance stands.
    if retrieved.is_none() && !citems.is_empty() && detect_languages(path).is_empty() {
        // Content-only repo: no packet stream exists, so the structure lane
        // inventories the live tree directly (same as the incremental path).
        let structure = resolve_structure_lane(None, "", path);
        // The G6 config lane runs here too: a pure
        // terraform/.env tree is the repo it was built for. It needs the spec
        // cache, so resolve it through the same loader the full path uses,
        // over an empty stream. Only the cache is kept: the server-entry and
        // emission lanes judge code, and this repo has none.
        //
        // No loadable cache must not cost the content lane its verdict: a
        // fresh install still has to catch a committed token. So that case
        // degrades to the content and structure lanes alone and names the
        // lane that did not run. An explicit `--specs-file` that fails to
        // load stays an error; the user asked for those specs.
        progress::step(&progress, "Resolving findings");
        let locked = Locked::new(Some(path));
        let loaded = match resolve_findings(
            store,
            keyset,
            "",
            specs_file,
            judgments,
            tiers,
            Some(path),
            &locked,
            true,
            &progress,
        ) {
            Ok((_, _, _, specs, .., rules)) => Some((specs, rules)),
            Err(e) if specs_file.is_none() => {
                progress.suspend(|| {
                    eprintln!(
                        "warning: the config lane did not run ({e:#}); \
                         only the content and structure lanes are reported"
                    )
                });
                None
            }
            Err(e) => return Err(e),
        };
        progress::step(&progress, "Running structure and config lanes");
        let specs = loaded.as_ref().map(|(s, _)| s);
        let lane = specs.map(|s| config_lane::run(path, s, &snapshot_name(path)));
        progress.finish_and_clear();
        return render_scan_output(
            state_path,
            path,
            &[],
            &citems,
            &[],
            &[],
            specs,
            &locked,
            loaded.as_ref().map(|(_, r)| r),
            &structure.ladder,
            &structure.rows,
            lane.as_ref(),
            None,
            // No call site for the decision model or the blend.
            None,
            None,
            out,
            color,
            start,
            // No language was detected on this path, so nothing could degrade.
            &[],
            Vec::new(),
            Vec::new(),
            Vec::new(),
            None,
            0,
            0,
            false,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            // The full path takes no `--hook`.
            render::GatedOperation::Commit,
            false,
            false,
            None,
            keyed_tier_skipped(tiers, specs_file),
        );
    }
    // The index is built with the test-path skip in place (see the
    // `--include-tests` guard in `run`), so a scan that lifted it does not
    // seed one. Its fingerprint is taken before any source is read: an edit
    // during the scan then makes the next pass's fingerprint differ.
    let tree = (retrieved.is_none() && !include_tests)
        .then(|| rvl_index::tree_fingerprint(path, &[index_dir, store.root()]));
    progress::step(&progress, "Retrieving call sites");
    let stream = resolve_packet_stream(retrieved, path, strict, include_tests, hook, &limits)?;
    let budget_cut = retrieval_cut_by_budget(&limits, !stream.degraded.is_empty());
    let mut steps = budget::Steps::new(limits, hook);
    steps.ended("retrieving call sites");
    if let Some(tree) = tree {
        progress.suspend(|| seed_packet_index(index_dir, path, tree, &stream));
    }
    progress::step(&progress, "Resolving findings");
    let locked = Locked::new(Some(path));
    let (findings, mut items, sites, specs, server, empty_api_corpus, judgments, protective, rules) =
        resolve_findings(
            store,
            keyset,
            &stream.text,
            specs_file,
            judgments,
            tiers,
            Some(path),
            &locked,
            true,
            &progress,
        )?;
    steps.ended("resolving findings");
    items.extend(citems);
    progress::step(&progress, "Running structure and config lanes");
    // Structure + server-entry lanes join the ladder at the same seam: both
    // are control-mapped advisory findings outside the per-class triage.
    let StructureLane {
        ladder: mut structure,
        rows: structure_rows,
    } = resolve_structure_lane(retrieved, &stream.text, path);
    // The G6 config lane: same repo, same specs, per-format retrievers.
    let lane = config_lane::run(path, &specs, &snapshot_name(path));
    structure.extend(server_to_findings(&server, &lane.liveness_probes));
    steps.ended("the structure and config lanes");
    let model = steps
        .run_bounded("the decision model", |left| {
            decision_lane(
                store, keyset, tiers, path, &findings, &sites, &specs, left, false, &progress,
            )
        })
        .unwrap_or_else(|| decision_lane_not_started(path, &progress));
    let blended = blend.then(|| {
        progress::step(&progress, "Blending");
        blend::run(
            path,
            None,
            &findings,
            &sites,
            &judgments,
            stdout_color(color),
            &limits,
        )
    });
    let (budget_cut, overran) = end_of_scan(&steps, budget_cut, limits.elapsed());
    refuse_overrun(strict, &limits, overran)?;
    progress.finish_and_clear();
    render_scan_output(
        state_path,
        path,
        &findings,
        &items,
        &sites,
        &protective,
        Some(&specs),
        &locked,
        Some(&rules),
        &structure,
        &structure_rows,
        Some(&lane),
        None,
        model.as_ref(),
        blended.as_ref(),
        out,
        color,
        start,
        &stream.degraded,
        unread_production_langs(path, &stream.degraded),
        stream.status.clone(),
        stream.retrievers.clone(),
        // Total retrieval failure renders as "call-site lane
        // INCOMPLETE" rather than aborting, so the helper-independent lanes
        // below still report.
        stream.total_failure.clone(),
        stream.generated_skipped,
        stream.proto_builders_skipped,
        empty_api_corpus,
        stream.test_files_skipped.clone(),
        stream.parse_incomplete.clone(),
        stream.retrieval.clone(),
        stream.dependencies_uninstalled.clone(),
        render::GatedOperation::Commit,
        false,
        budget_cut,
        overran,
        keyed_tier_skipped(tiers, specs_file),
    )
}

/// Did the scan budget cut retrieval short? Asked as soon as retrieval
/// returns, so a budget the later lanes spend does not count: it is spent
/// now, and retrieval reported something it did not read.
fn retrieval_cut_by_budget(limits: &budget::Limits, degraded: bool) -> bool {
    degraded && limits.spent().is_some()
}

/// Judge `waivers` against each site of each ladder row, not against the row's
/// first site: a waiver for one file must not hide the same class in another.
/// A row with every site waived is suppressed whole. A row with some sites
/// waived keeps its id and only the unwaived sites, and the waived sites
/// become a suppressed row of their own, so the footer counts them. A row
/// with no site waived is unchanged.
fn apply_waivers(ladder: &mut Vec<render::Finding>, waivers: &[waiver::Waiver], today: &str) {
    let mut waived_rows = Vec::new();
    for f in ladder.iter_mut() {
        // Every lane lists the sites of its rows: a row with none cannot be
        // judged, and treating it as waived or as kept would both be a guess.
        assert!(
            !f.sites.is_empty(),
            "ladder row {} ({}) lists no sites",
            f.id,
            f.class_rule
        );
        let (waived, kept): (Vec<String>, Vec<String>) =
            f.sites.iter().cloned().partition(|s| {
                waiver::is_waived(&f.class_rule, waiver::site_path(s), waivers, today)
            });
        if kept.is_empty() {
            f.suppressed = true;
        } else if !waived.is_empty() {
            let mut rest = narrowed(f, waived);
            rest.id = render::finding_id(&format!("{}:waived", f.id));
            rest.suppressed = true;
            waived_rows.push(rest);
            *f = narrowed(f, kept);
        }
    }
    ladder.extend(waived_rows);
}

/// `f` cut down to `sites`, a non-empty subset of its own.
fn narrowed(f: &render::Finding, sites: Vec<String>) -> render::Finding {
    render::Finding {
        site: sites[0].clone(),
        site_count: sites.len(),
        example_sites: sites.iter().take(3).cloned().collect(),
        sites,
        ..f.clone()
    }
}

/// What `scan` persists for `explain`/`suppress` to resolve finding ids from.
/// The ladder prints `explain: rvl explain <id>` as a copy-pasteable hint;
/// without this state the hint silently re-scans the CURRENT directory with
/// DEFAULT inputs, which is a different scan (an earlier change: a scan run with
/// --retrieved/--specs-file printed ids that bare `explain` could never find).
#[derive(serde::Serialize, serde::Deserialize)]
struct LastScan {
    /// Canonical root of the scanned repo; `suppress` writes its waiver here
    /// when no path is given.
    root: String,
    findings: Vec<render::Finding>,
}

/// The last-scan state file: a sibling of the spec-cache dir, so it lives
/// under the same RVL_CACHE_DIR umbrella and never touches the scanned
/// repo.
fn last_scan_path(cache_dir: &std::path::Path) -> PathBuf {
    cache_dir
        .parent()
        .unwrap_or(cache_dir)
        .join("last-scan.json")
}

/// Best-effort persist: a scan must never fail because its state file could
/// not be written, but the degradation is said out loud because it breaks the
/// verbatim `explain` hint.
fn save_last_scan(state: &std::path::Path, root: &std::path::Path, findings: &[render::Finding]) {
    let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let ls = LastScan {
        root: canonical.to_string_lossy().into_owned(),
        findings: findings.to_vec(),
    };
    let write = || -> anyhow::Result<()> {
        if let Some(dir) = state.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(state, serde_json::to_string(&ls)?)?;
        Ok(())
    };
    if let Err(e) = write() {
        eprintln!(
            "warning: could not save scan state to {} ({e}); `{BIN} explain <id>` \
             will need the same path/flags this scan used",
            state.display()
        );
    }
}

/// Missing or unreadable state is simply "no last scan" (first run, cleared
/// cache, or a corrupt file) -- callers fall back to a live re-scan.
fn load_last_scan(state: &std::path::Path) -> Option<LastScan> {
    serde_json::from_str(&std::fs::read_to_string(state).ok()?).ok()
}

/// Sites the specs resolved as BLOCKING BY DESIGN, and the distinct
/// `<class> (<role>)` labels behind them.
///
/// These are already inside `resolved` (a not-applicable is a conclusion) and
/// they produce no finding, because there is no deadline to add to a server's
/// main loop. Without this they would leave the report in silence, and a class
/// that vanishes without explanation is indistinguishable from a scanner that
/// stopped looking — so the count and the identities are printed in COVERAGE.
///
/// The reason string is the propagation layer's output CONTRACT. `rvl_spec`
/// owns both ends of this one — the format in `spec_gate`, the reader in
/// `by_design_label` — so the two cannot drift apart here.
fn by_design_coverage(findings: &[rvl_propagate::Finding]) -> (usize, Vec<String>) {
    let mut count = 0;
    let mut classes: Vec<String> = Vec::new();
    for f in findings {
        let Some(label) = rvl_spec::by_design_label(&f.reason) else {
            continue;
        };
        count += 1;
        if !classes.iter().any(|c| c == label) {
            classes.push(label.to_string());
        }
    }
    classes.sort();
    (count, classes)
}

/// Render the ladder + optional `--out` JSON for a completed scan. Shared by
/// the packet-stream path and the incremental path so both report identically.
#[allow(clippy::too_many_arguments)]
fn render_scan_output(
    state_path: &std::path::Path,
    path: &std::path::Path,
    findings: &[rvl_propagate::Finding],
    items: &[rvl_triage::TriagedItem],
    sites: &[rvl_core::Site],
    // The protective sites, for `--out` alone: never judged.
    protective: &[rvl_core::Site],
    // The specs the propagation ran against. Carried this far because the
    // ladder's sentence for an unbounded call depends on what the LIBRARY does
    // with no explicit bound, and only the spec knows that.
    // `None` only on the content-only path when no spec cache is loadable.
    specs: Option<&rvl_spec::SpecCache>,
    // The repository's locked versions the propagation judged with.
    locked: &Locked,
    // The rules versions for `--out`; `None` exactly when `specs` is.
    rules: Option<&out_doc::OutRules>,
    structure: &[render::Finding],
    // The structure lane's eval rows for `--out`, every control's verdict.
    // Empty when the lane did not run. `structure` above
    // also carries the server-entry rows, so the two are not the same list.
    structure_rows: &[out_doc::OutSite],
    config: Option<&config_lane::LaneOutput>,
    hook_agent: Option<&agent::HookOutput>,
    // The decision-model lane; None when the repo did not turn it on.
    model: Option<&decision::LaneOutput>,
    // `scan --blend`; None when not requested.
    blended: Option<&blend::BlendOutput>,
    out: Option<&std::path::Path>,
    color: Option<&str>,
    start: std::time::Instant,
    degraded: &[LangDegradation],
    // The degraded languages with production sources in the code the scan
    // was asked about: the verdict line names them and does not say "clean".
    unread_langs: Vec<String>,
    // Every language seen and what happened to it.
    lang_status: Vec<render::LangStatus>,
    // Which helper file ran per language and how it was found.
    retrievers: Vec<render::RetrieverInfo>,
    // A whole-pass degradation from the incremental path: the
    // retrieval covered only the reused portion. Threaded into COVERAGE rather
    // than left on stderr, because when the lane comes back EMPTY the coverage
    // line is the sentence that decides whether the reader believes there was
    // nothing to scan or that nothing got scanned.
    degraded_note: Option<String>,
    // Machine-generated files dropped before evaluation.
    generated_skipped: usize,
    // Generated protobuf builder sites dropped before evaluation.
    proto_builders_skipped: usize,
    // The commercial tier loaded with zero API specs over real call sites
    // is threaded into COVERAGE beside the stderr warning.
    empty_api_corpus: bool,
    // Test files the retrievers declined to read, per language.
    test_files_skipped: Vec<render::TestFilesSkipped>,
    // Files the retrievers parsed only partly, per language.
    parse_incomplete: Vec<render::ParseIncomplete>,
    // The retrieval denominator per language.
    retrieval: Vec<rvl_core::RetrievalCensus>,
    // Workspaces scanned without their installed dependencies, per language.
    dependencies_uninstalled: Vec<render::DependenciesUninstalled>,
    // What a blocking verdict stops, so the verdict and the bypass hint say
    // "push" under the pre-push hook.
    operation: render::GatedOperation,
    // An incremental pass: no code read because the code went unread exits
    // EXIT_UNREAD instead of failing open.
    unread_fails: bool,
    // The scan budget ran out while code was still being read, or a hook scan
    // ran past it.
    budget_cut: bool,
    // The step a hook scan ran past its budget in, when it read its code.
    budget_ran_over: Option<&str>,
    // No API key, so the commercial tier was not loaded: the footer says a
    // key would check more of the no-spec sites.
    keyless: bool,
) -> anyhow::Result<ExitCode> {
    // Resolved = the scanner reached a conclusion (bounded/unbounded blocking,
    // or non-blocking). The rest abstain; bucket them by the lever that closes
    // each: no spec -> mint, truncated search -> retrieval depth, "depends" ->
    // per-site judge. Reason strings are the propagation layer's output contract.
    let resolved = findings.iter().filter(|f| f.verdict.is_resolved()).count();
    // A language whose gap is soft (see `is_soft_gap`) is named
    // apart from one that failed: the first asks for an install, the second
    // is a gap the verdict must not vouch for.
    let (not_installed_langs, unread_langs): (Vec<String>, Vec<String>) =
        unread_langs.into_iter().partition(|l| {
            let mut gaps = degraded
                .iter()
                .filter(|d| d.lang.to_string() == *l)
                .peekable();
            gaps.peek().is_some() && gaps.all(|d| is_soft_gap(d.kind))
        });
    let mut coverage = render::Coverage {
        operation,
        resolved,
        total: sites.len(),
        generated_skipped,
        proto_builders_skipped,
        empty_api_corpus,
        test_files_skipped,
        parse_incomplete,
        dependencies_uninstalled,
        degraded_note,
        unread_fails,
        budget_cut,
        budget_ran_over: budget_ran_over.map(str::to_string),
        keyless,
        lang_status,
        retrievers,
        retrieval,
        unread_langs,
        not_installed_langs,
        // A language that never retrieved is NOT an abstaining site: it is
        // absent from `total` entirely, so it has to be reported separately or
        // the percentage silently describes a smaller repo than the user has.
        degraded: degraded
            .iter()
            .map(|d| render::DegradedLang {
                lang: d.lang.to_string(),
                abstained: d.kind == DegradeKind::Abstained,
                not_installed: d.kind == DegradeKind::NotInstalled,
                reason: d.reason.clone(),
            })
            .collect(),
        ..Default::default()
    };
    (coverage.by_design, coverage.by_design_classes) = by_design_coverage(findings);
    coverage.by_lang = lang_coverage(findings, sites);
    coverage.blend_incomplete = blended.and_then(|b| b.incomplete.clone());
    coverage.decision_model = model
        .map(|m| m.summary.coverage.clone())
        .unwrap_or_default();
    coverage.agent_no_control = hook_agent
        .map(|a| a.gate_findings.as_slice())
        .into_iter()
        .chain(blended.map(|b| b.gate_findings.as_slice()))
        .map(agent::no_control_count)
        .sum();
    coverage.structure =
        render::StructureCoverage::from_verdicts(structure_rows.iter().map(|r| r.verdict.as_str()));
    for f in findings.iter().filter(|f| !f.verdict.is_resolved()) {
        if f.reason.starts_with("no spec") {
            coverage.abstain_no_spec += 1;
        } else if f.reason.contains("truncated") || f.reason.contains("names no bounding field") {
            // Both are "spec present, bound not establishable here", and both
            // close the same way: a declared bound in .revelara.yaml.
            coverage.abstain_bounds += 1;
        } else if f.reason.contains("depends") || f.reason.contains("per-site") {
            coverage.abstain_judge += 1;
        } else {
            coverage.abstain_other += 1;
        }
    }
    let mut ladder_findings = triage_to_findings(items, specs, locked);
    // Repo-structure lane findings join the ladder (always Advisory) and the
    // persisted last-scan state, so explain/suppress resolve their ids too.
    ladder_findings.extend(structure.iter().cloned());
    // Config-lane findings join the ladder as ordinary rows BEFORE waivers,
    // so a `.revelara.yaml` waiver on `<format>.<key>` suppresses them the
    // same way it suppresses a code class.
    if let Some(lane) = config {
        ladder_findings.extend(lane.findings.iter().cloned());
    }
    // Hook-mode agent adjudication: gate-mode rows join the
    // ladder BEFORE waivers (so `agent.<type>.<method>` waivers suppress them
    // like any class) — this list is EMPTY unless the repo committed
    // `scanner.agent_verdicts: gate`; advisory verdicts live only in the
    // agent block printed after the ladder. The eval rows (`--out`) below are
    // built from `findings`, which agent verdicts never touch.
    if let Some(a) = hook_agent {
        ladder_findings.extend(a.gate_findings.iter().cloned());
    }
    // Decision-model violations: advisory rows, waivable as `model.<control>`.
    if let Some(m) = model {
        ladder_findings.extend(m.findings.iter().cloned());
    }
    // `--blend` follows the same rule: rows only in gate mode, agent-tagged.
    if let Some(b) = blended {
        ladder_findings.extend(b.gate_findings.iter().cloned());
    }

    // Apply `.revelara.yaml` waivers (PATH-relative, the same base the retriever
    // used). A waived finding is folded into the Suppressed section: reported in
    // the footer count, kept out of BLOCKING/ADVISORY. Missing config = no-op.
    let waivers = waiver::load_waivers(&path.join(".revelara.yaml"));
    if !waivers.is_empty() {
        apply_waivers(&mut ladder_findings, &waivers, &rvl_cache::today_utc());
    }

    stamp_factors(&mut ladder_findings, specs);
    render::debug_assert_titles_fit(&ladder_findings);

    // Persist the ladder so the printed `explain:`/`suppress:` hints resolve
    // verbatim, from any directory, without re-running this scan's inputs.
    save_last_scan(state_path, path, &ladder_findings);

    // The gate verdict, computed ONCE from the same `classify` the footer
    // uses, then shared by the printed ladder, the --out document's `exit`
    // field, and the process exit code, so no pair of them can ever disagree
    // (invariant, extended to the document).
    let blocked = render::blocking_count(&ladder_findings) > 0;
    let unread = !blocked && coverage.unread_exit();
    let exit = if blocked {
        EXIT_BLOCKED
    } else if unread {
        EXIT_UNREAD
    } else {
        0
    };

    // Build the structured scan document (rvl-scan/v1) BEFORE the ladder
    // render consumes `coverage`. Deterministic-engine truth only; the agent
    // block rides as an opaque, provenance-tagged string.
    let doc = out.map(|_| {
        out_doc::build(
            &ladder_findings,
            &coverage,
            config.map(|lane| &lane.coverage),
            findings,
            sites,
            structure_rows,
            config.map(|lane| &lane.sites),
            hook_agent
                .map(|a| a.block.as_str())
                .filter(|b| !b.is_empty()),
            blended.map(|b| &b.summary),
            exit,
        )
        .with_decision_model(model.map(|m| m.summary.clone()))
        .with_protective_sites(protective)
        .with_rules(rules)
    });

    let elapsed = format!("scan complete in {:.2}s", start.elapsed().as_secs_f64());
    print!(
        "{}",
        render::render_ladder(
            &ladder_findings,
            coverage,
            config.map(|lane| &lane.coverage),
            &elapsed,
            stdout_color(color)
        )
    );
    // The agent block renders AFTER the ladder, in its own provenance-tagged
    // section — agent output never mixes into the deterministic sections.
    if let Some(a) = hook_agent {
        if !a.block.is_empty() {
            print!("\n{}", a.block);
        }
    }
    if let Some(b) = blended {
        print!("\n{}", b.block);
    }

    if let (Some(p), Some(doc)) = (out, doc.as_ref()) {
        std::fs::write(p, serde_json::to_string_pretty(doc)?)?;
        println!("\nwrote {}", p.display());
    }
    // The gate. Both scan paths (packet stream and incremental) funnel through
    // here, so this is the single place the blocking verdict becomes a process
    // status — derived from the same `classify` the footer used, never a second
    // opinion. See EXIT_BLOCKED for the full contract.
    if blocked || unread {
        // rvl-cli v1's `--mode eval`: the user disarmed this
        // gate deliberately, and an upgrade must not re-arm it. Reported, not
        // silent — the ladder above already printed every finding.
        if compat::never_block() {
            println!("{}", compat::EVAL_MODE_NOTE);
            return Ok(ExitCode::SUCCESS);
        }
        // Name the AUDITED way through. Without this line the
        // only bypass a blocked committer can find is `--no-verify`, which
        // skips every hook and leaves no record; the force-through leaves one.
        println!("{}", force::force_through_hint(operation));
        return Ok(ExitCode::from(exit));
    }
    Ok(ExitCode::SUCCESS)
}

// --- incremental scan: warm re-scan via the persistent packet index ---
//
// A warm re-scan hashes the candidate source files, reuses indexed packets for
// the ones whose content is unchanged, and re-retrieves ONLY the changed files
// through the language helpers (`--files a,b,c`). Reused + freshly retrieved
// sites are merged and fed into the same pipeline a full scan uses; the changed
// files are re-indexed so the next run treats them as unchanged.
//
// Two invariants, inherited from rvl-index:
//   * Reuse and merge key on the full `site_key` (path:line:client_type:method),
//     never file:line: one location can resolve to several sites with different
//     verdicts, and a file:line key silently drops one of a colliding pair.
//   * The retrieval runs under the scan's own limits (`--scan-budget`,
//     `--helper-timeout`), never a shorter cap of its own. When those are
//     exhausted the scan degrades to the reused portion; `--strict` refuses
//     the partial answer instead, for CI.

/// How many unindexed files a warm pass reads before it says why it is slow:
/// a cold index on a large repository takes as long as a full scan, once.
const COLD_READ_NOTE_FILES: usize = 200;

/// A real `rvl_index::Retriever`: shells out to the language helpers for a
/// specific CHANGED-file list. Files are grouped by extension -> language and
/// each language's helper runs once over just that language's changed files.
struct HelperRetriever {
    root: PathBuf,
    name: String,
    /// Languages that degraded during an incremental re-retrieve.
    /// Shared rather than owned because the retriever is moved
    /// into the wall-budget thread, so the caller needs a handle that survives
    /// the move; `rvl_index::Retriever` also only hands out `&self`. The
    /// alternative is letting one language's refusal abort the whole delta,
    /// which is the same bug this change fixes on the full path.
    degraded: std::sync::Arc<std::sync::Mutex<Vec<LangDegradation>>>,
    /// Languages whose helper resolved against an uninstalled dependency
    /// tree during this pass. Shared for the same reason
    /// `degraded` is, and read per language for the same reason the full
    /// path does: the merged `RepoConfig` no longer knows whose count it is.
    dependencies_uninstalled:
        std::sync::Arc<std::sync::Mutex<Vec<render::DependenciesUninstalled>>>,
    /// Distinct machine-generated files whose packets this pass dropped.
    /// Shared for the same reason `degraded` is.
    generated_skipped: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// The scan's limits, so a helper still running when they run out is
    /// killed rather than left behind by the abandoned worker thread.
    limits: budget::Limits,
    /// The packet index's construction facts for every file of a language
    /// this pass does not retrieve, by language, for each language whose
    /// files it holds them all for ([`indexed_facts`]). Then tsindex reads
    /// only the changed files and what they import, and javaindex parses
    /// only the changed files and loads the classes they use.
    indexed: std::collections::BTreeMap<Lang, Vec<rvl_core::ConfigFact>>,
    /// Languages whose narrowed run the helper refused, read whole instead.
    /// Shared for the same reason `degraded` is.
    narrow_refused: std::sync::Arc<std::sync::Mutex<Vec<Lang>>>,
}

impl HelperRetriever {
    /// Record a language that contributed nothing. A poisoned lock is ignored
    /// rather than propagated: losing a COVERAGE line is not worth failing a
    /// scan that otherwise succeeded, and the poison can only come from a
    /// panic that is already being reported.
    fn push_degradation(&self, d: LangDegradation) {
        if let Ok(mut g) = self.degraded.lock() {
            g.push(d);
        }
    }

    /// Record a language read whole although the index held its other files.
    /// A poisoned lock loses a `--verbose` line, as in `push_degradation`.
    fn refuse_narrow(&self, lang: Lang) {
        if let Ok(mut g) = self.narrow_refused.lock() {
            g.push(lang);
        }
    }

    /// Retrieve packets for `changed` (absolute paths), returning the sites and
    /// the repo-scoped construction facts (carried by whichever helper ran).
    /// Sites keep the repo-relative `file_path` the helpers emit.
    fn retrieve_full(
        &self,
        changed: &[PathBuf],
    ) -> anyhow::Result<(Vec<rvl_core::Site>, rvl_core::RepoConfig)> {
        // Group changed files by language, as repo-relative paths for `--files`.
        let mut by_lang: std::collections::BTreeMap<Lang, Vec<String>> =
            std::collections::BTreeMap::new();
        for p in changed {
            if let Some(lang) = lang_of_path(p) {
                by_lang
                    .entry(lang)
                    .or_default()
                    .push(repo_relative(&self.root, p));
            }
        }
        let mut sites = Vec::new();
        let mut repo_cfg = rvl_core::RepoConfig::default();
        // The same lists a full scan gives the helpers, so a file reads the
        // same here as there: a changed test file is recorded as skipped
        // without a helper, and a helper's neighbours come from the list.
        let langs: Vec<Lang> = by_lang.keys().copied().collect();
        let mut sources = helper_sources(&self.root, &langs, false);
        for (lang, mut files) in by_lang {
            let mut listed = sources.remove(&lang).map(|l| l.files);
            if listed.is_some() {
                let (tests, rest): (Vec<String>, Vec<String>) = files
                    .into_iter()
                    .partition(|f| rvl_structure::is_test_material(f));
                files = rest;
                repo_cfg.test_files_skipped += tests.len();
                repo_cfg.test_files_skipped_paths.extend(tests);
                // An empty `--files` asks for the whole tree, not for none.
                if files.is_empty() {
                    continue;
                }
            }
            // The files whose construction facts this run reads; the index
            // holds the rest.
            let read = files.clone();
            let mut indexed = self.indexed.get(&lang).filter(|_| listed.is_some());
            let mut narrow = false;
            match lang {
                // The changed files are the whole list: tsindex loads them
                // and what they import, and reads sites from them alone.
                Lang::TypeScript if indexed.is_some() => {
                    listed = Some(std::mem::take(&mut files));
                }
                // javaindex parses the `--files` units and loads the classes
                // they use from the whole list's source roots. It refuses a
                // `--files` entry the list does not hold, which today's call
                // reports as unread.
                Lang::Java
                    if indexed.is_some()
                        && listed
                            .as_ref()
                            .is_some_and(|l| files.iter().all(|f| l.contains(f))) =>
                {
                    narrow = true
                }
                Lang::Java if indexed.is_some() => {
                    self.refuse_narrow(lang);
                    indexed = None;
                }
                _ => indexed = None,
            }
            let helper = match resolve_helper(lang) {
                Ok(h) => h,
                Err(e) => {
                    // Not installed, as the full scan says: the reader is
                    // owed an install command, not a failure to report.
                    self.push_degradation(LangDegradation {
                        lang,
                        kind: DegradeKind::NotInstalled,
                        reason: format!("{e:#}"),
                    });
                    continue;
                }
            };
            // The index is built with the test-path skip in place, so the
            // warm path never lifts it (the `scan` dispatch refuses the
            // combination); an index half built each way would make the
            // reused portion and the re-parsed portion answer different
            // questions.
            let ran = run_helper(
                lang,
                &helper,
                &self.root,
                &self.name,
                &files,
                listed.as_deref(),
                narrow,
                &self.limits,
            );
            // A listed file with no source root cannot be loaded: read the
            // whole list, as a cold index does.
            let ran = match ran {
                Err(e) if e.is::<NarrowRefused>() => {
                    self.refuse_narrow(lang);
                    indexed = None;
                    run_helper(
                        lang,
                        &helper,
                        &self.root,
                        &self.name,
                        &files,
                        listed.as_deref(),
                        false,
                        &self.limits,
                    )
                }
                ran => ran,
            };
            let stream = match ran? {
                Ok(s) => s,
                Err((kind, reason)) => {
                    self.push_degradation(LangDegradation { lang, kind, reason });
                    continue;
                }
            };
            // An incremental pass drops the same generated files and builder
            // sites as the full one, or a changed file would bring them back.
            let (stream, gen) = strip_generated_packets(&stream, &self.root);
            self.generated_skipped
                .fetch_add(gen, std::sync::atomic::Ordering::Relaxed);
            let (stream, _) = proto_builders::strip_proto_builder_packets(&stream, &self.root);
            let (mut got, mut cfg, _skipped) = rvl_core::parse_stream(&stream);
            if let Some(facts) = indexed {
                cfg.constructions = with_indexed_facts(facts, &cfg.construction_sites, &read);
                cfg.construction_sites.clear();
                cfg.fold_constructions();
            }
            sites.append(&mut got);
            // Same tolerance as `push_degradation`: a poisoned lock loses a
            // COVERAGE line, never the scan.
            if let Ok(mut g) = self.dependencies_uninstalled.lock() {
                g.extend(dependencies_uninstalled_of(&lang.to_string(), &cfg));
            }
            // The test files the helper declined to read ride `cfg` too
            // (`test_files_skipped_paths`), and `absorb` concatenates them,
            // so the caller can flag each one in the index.
            // MERGED across languages (RepoConfig::absorb): helpers emit
            // whole-repo constructions regardless of `--files`, and one
            // language's facts must never erase another's. The old
            // last-non-empty-wins here kept ONE language's facts at most, and
            // was also the only thing standing between an empty repo_config
            // and the erasure hazard parse_stream itself now guards against.
            repo_cfg.absorb(cfg);
        }
        Ok((sites, repo_cfg))
    }
}

impl rvl_index::Retriever for HelperRetriever {
    fn retrieve(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<rvl_core::Site>> {
        Ok(self.retrieve_full(paths)?.0)
    }
}

/// The languages a hook pass narrows: their helpers read the changed files
/// and what those use, and the index supplies the other files' construction
/// facts.
const NARROWED_LANGS: [Lang; 2] = [Lang::TypeScript, Lang::Java];

/// The construction facts the packet index holds for every `lang` source of
/// the repository not in `changed`, or `None` when any one has no entry at
/// its content on disk. `None` too when `changed` holds no `lang` source,
/// and when a stored fact's `timeout_via` names a file in `changed` or one
/// that is gone: the fact was read from that file as it was, and its entry
/// does not record it as a dependency.
fn indexed_facts(
    index: &rvl_index::PacketIndex,
    root: &Path,
    changed: &[PathBuf],
    lang: Lang,
) -> anyhow::Result<Option<Vec<rvl_core::ConfigFact>>> {
    let in_lang: std::collections::HashSet<String> = changed
        .iter()
        .filter(|p| lang_of_path(p) == Some(lang))
        .map(|p| repo_relative(root, p))
        .collect();
    if in_lang.is_empty() {
        return Ok(None);
    }
    let changed: std::collections::HashSet<String> =
        changed.iter().map(|p| repo_relative(root, p)).collect();
    let mut sources = helper_sources(root, &[lang], false);
    let listed = sources.remove(&lang).unwrap_or_default();
    let mut facts = Vec::new();
    for rel in listed.files.iter().filter(|f| !changed.contains(*f)) {
        let file = root.join(rel);
        let Ok(hash) = rvl_index::hash_file(&file) else {
            return Ok(None);
        };
        match index.lookup(&file, &hash)? {
            Some(entry) => facts.extend(entry.constructions),
            None => return Ok(None),
        }
    }
    let stale = facts
        .iter()
        .flat_map(|f| &f.timeout_via)
        .any(|v| changed.contains(&v.file) || !root.join(&v.file).exists());
    if stale {
        return Ok(None);
    }
    Ok(Some(facts))
}

/// How a hook pass read `lang`'s changed files, for `--verbose`: `narrowed`
/// when the index held every other file, `refused` when the helper could not
/// read the changed files alone (a listed Java file with no source root, or
/// a changed one the list does not hold) and read the whole list.
fn narrowed_read_line(lang: Lang, narrowed: bool, refused: bool) -> String {
    let what = match lang {
        Lang::Java => "the classes they use",
        _ => "what they import",
    };
    match (narrowed, refused) {
        (true, false) => format!(
            "incremental: {lang}: read the changed files and {what}; the index holds the rest"
        ),
        (true, true) => format!(
            "incremental: {lang}: read the whole program; the helper cannot read the changed \
             files alone"
        ),
        (false, _) => format!(
            "incremental: {lang}: read the whole program; the index does not hold every other \
             file at its current content"
        ),
    }
}

/// The construction facts of a narrowed helper run: the index's for the
/// files it did not retrieve, and its own (`got`) for the files it read.
/// What it reports for a file it only loaded is dropped: the index holds it.
fn with_indexed_facts(
    indexed: &[rvl_core::ConfigFact],
    got: &[rvl_core::ConfigFact],
    read: &[String],
) -> Vec<rvl_core::ConfigFact> {
    let read: std::collections::HashSet<&str> = read.iter().map(String::as_str).collect();
    indexed
        .iter()
        .chain(got.iter().filter(|f| read.contains(f.file.as_str())))
        .cloned()
        .collect()
}

/// The construction facts the helpers located in `rel`, as the index stores
/// them beside the file's packets.
fn facts_in(cfg: &rvl_core::RepoConfig, rel: &str) -> Vec<rvl_core::ConfigFact> {
    cfg.construction_sites
        .iter()
        .filter(|f| f.file == rel)
        .cloned()
        .collect()
}

/// What a budgeted retrieval produced: the fresh sites, the repo config, and a
/// degradation note when the wall budget was hit or the retriever errored under
/// fail-open. `degraded` gates re-indexing: files we did not actually retrieve
/// must NOT be recorded as scanned, or the next run skips them.
#[derive(Debug, Default)]
struct RetrieveResult {
    sites: Vec<rvl_core::Site>,
    repo_cfg: rvl_core::RepoConfig,
    degraded_note: Option<String>,
    /// Languages whose helper contributed nothing to THIS pass. The same
    /// re-indexing rule as `degraded_note`, applied per language instead of to
    /// the whole pass.
    ///
    /// `degraded_note` is set only for a whole-pass failure (wall budget, a
    /// retriever error under fail-open); a single language degrading inside
    /// `retrieve_full` left it `None`, so the changed files of that language
    /// were written to the index as SCANNED WITH ZERO PACKETS. The next run
    /// found them unchanged, reused the empty result, never ran the helper, and
    /// therefore never degraded — a clean verdict over unread code, one run
    /// later. That is the same "permanently green gate" this change is about,
    /// merely deferred, and it would have made the rest of the fix hollow.
    ///
    /// Per-language rather than per-pass on purpose: fail-open per language is
    /// the documented default, so a Python failure must not stop the Go files
    /// of the same commit from warming the index, and must not alter the
    /// verdict line either.
    degraded_langs: Vec<Lang>,
    /// Languages whose helper ran this pass against an uninstalled
    /// dependency tree. Filled in by the caller, like
    /// `degraded_langs`. Empty when no helper ran: the packet index does not
    /// record the dependency state its reused packets were resolved under.
    dependencies_uninstalled: Vec<render::DependenciesUninstalled>,
}

/// The outcome of running a closure under a wall-clock cap.
enum Budgeted<T> {
    Done(T),
    TimedOut,
    Failed(anyhow::Error),
}

/// Run `f` on a worker thread and wait at most `cap`. On timeout every helper
/// the worker started is killed and reaped (within `child::CANCEL_REAP_BOUND`)
/// before this returns, and the worker starts no more, so nothing the pass
/// ran outlives the step even when rvl exits right after it. The worker
/// thread itself is left to finish on its own. Sync by design: no async
/// runtime, like the rest of the binary.
fn run_with_budget<T, F>(cap: std::time::Duration, f: F) -> Budgeted<T>
where
    T: Send + 'static,
    F: FnOnce() -> anyhow::Result<T> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    let scope = child::Scope::new();
    let worker_scope = scope.clone();
    std::thread::spawn(move || {
        let _entered = worker_scope.enter();
        let _ = tx.send(f());
    });
    match rx.recv_timeout(cap) {
        Ok(Ok(v)) => Budgeted::Done(v),
        Ok(Err(e)) => Budgeted::Failed(e),
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            // Past the bound a group is only killed, not yet reaped; the scan
            // goes on rather than hang on a machine too loaded to reap it.
            scope.cancel(child::CANCEL_REAP_BOUND);
            Budgeted::TimedOut
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            Budgeted::Failed(anyhow::anyhow!("retrieval worker exited without a result"))
        }
    }
}

/// Turn a budget outcome into a `RetrieveResult`, applying the fail-open /
/// `--strict` policy. Pure and thread-free so the policy is unit-testable.
fn resolve_budgeted(
    outcome: Budgeted<(Vec<rvl_core::Site>, rvl_core::RepoConfig)>,
    strict: bool,
    changed_len: usize,
    // The limit that cut the pass, named in what a timeout reports.
    budget: Option<budget::Cause>,
) -> anyhow::Result<RetrieveResult> {
    match outcome {
        Budgeted::Done((sites, repo_cfg)) => Ok(RetrieveResult {
            sites,
            repo_cfg,
            degraded_note: None,
            // Filled in by the caller, which holds the per-language degradation
            // collector this function never sees.
            degraded_langs: Vec::new(),
            dependencies_uninstalled: Vec::new(),
        }),
        Budgeted::TimedOut => {
            let budget = budget.map_or_else(|| "the scan budget".to_string(), |c| c.to_string());
            if strict {
                anyhow::bail!(
                    "{budget} ran out retrieving {changed_len} changed file(s); \
                     --strict refuses a partial answer"
                );
            }
            Ok(RetrieveResult {
                sites: Vec::new(),
                repo_cfg: rvl_core::RepoConfig::default(),
                degraded_note: Some(format!(
                    "retrieval capped by {budget}: {changed_len} changed file(s) not re-scanned; \
                     results cover the reused portion only"
                )),
                // A whole-pass degradation already blocks re-indexing outright.
                degraded_langs: Vec::new(),
                dependencies_uninstalled: Vec::new(),
            })
        }
        Budgeted::Failed(e) => {
            if strict {
                return Err(e);
            }
            Ok(RetrieveResult {
                sites: Vec::new(),
                repo_cfg: rvl_core::RepoConfig::default(),
                degraded_note: Some(format!(
                    "retrieval failed ({e}); results cover the reused portion only"
                )),
                degraded_langs: Vec::new(),
                dependencies_uninstalled: Vec::new(),
            })
        }
    }
}

/// Merge reused and freshly-retrieved sites, de-duplicating on the full
/// `site_key`. Reused and fresh come from disjoint file sets, so this normally
/// drops nothing; keying on `site_key` (never file:line) guarantees a location
/// that resolves to two sites with different client types keeps both. The
/// site kind is part of the key: a limiter's `Get` is a call site and a
/// protective site with one site key, and both are kept.
fn merge_on_site_key(
    reused: Vec<rvl_core::Site>,
    fresh: Vec<rvl_core::Site>,
) -> Vec<rvl_core::Site> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(reused.len() + fresh.len());
    for s in reused.into_iter().chain(fresh) {
        if seen.insert((s.site_kind.clone(), rvl_index::site_key(&s))) {
            out.push(s);
        }
    }
    out
}

/// Sort sites by file, line, then the rest of the site key, so every lane
/// and aggregate reads them in one order whatever order retrieval gave.
fn sort_sites(sites: &mut [rvl_core::Site]) {
    sites.sort_by(|a, b| {
        (&a.file_path, a.line_number, &a.site_kind)
            .cmp(&(&b.file_path, b.line_number, &b.site_kind))
            .then_with(|| (&a.client_type, &a.method).cmp(&(&b.client_type, &b.method)))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });
}

/// The assembled result of a warm pass.
struct IncrementalScan {
    sites: Vec<rvl_core::Site>,
    repo_cfg: rvl_core::RepoConfig,
    reused_files: usize,
    retrieved_files: usize,
    degraded_note: Option<String>,
    /// Repo-relative paths this pass RE-PARSED because the index held no
    /// current entry for them — a retrieval fact, nothing more.
    ///
    /// DELIBERATELY NOT THE GATE'S CHANGED SET. It used to be, and
    /// that made `--changed-only` a function of cache state: a cold index has
    /// nothing to compare against, so every file landed here and the gate
    /// widened to the whole repository. The changed set now comes from git
    /// (`changed::resolve`); this field survives only as the advisory fallback
    /// for a scan that is not in a git work tree and did not ask to be scoped.
    reparsed_files: Vec<String>,
    /// Languages whose helper abstained or failed during this pass.
    /// Distinct from `degraded_note`, which is about the wall
    /// budget: this is about a language contributing nothing at all.
    lang_degraded: Vec<LangDegradation>,
    /// Test files the helpers declined to read, per language, REPOSITORY-WIDE
    ///: reused entries the index flagged when they were first
    /// retrieved plus the ones this pass re-parsed. A per-pass delta here
    /// would print nothing on every warm scan after the first, and a skip
    /// nobody is told about is the silent exclusion the line exists to
    /// prevent.
    test_files_skipped: Vec<render::TestFilesSkipped>,
    /// Files the helpers parsed only partly, per language, REPOSITORY-WIDE
    /// like the skip count above and for the same reason: a
    /// reused entry whose parse was incomplete is still incomplete, and a
    /// pass that re-parsed nothing must still say so.
    parse_incomplete: Vec<render::ParseIncomplete>,
    /// Languages whose helper ran THIS pass against an uninstalled
    /// dependency tree. Unlike the test-file skip this is the
    /// pass's own observation, not a repository-wide one: the index keeps no
    /// record of the dependency state behind a reused packet.
    dependencies_uninstalled: Vec<render::DependenciesUninstalled>,
    /// The candidate set was EMPTY: this tree holds no file any retriever
    /// reads. Not a degradation and not an error — there was
    /// nothing to retrieve — but the caller must SAY so, because a gate that
    /// prints an empty report reads as broken just like one that errors.
    no_supported_sources: bool,
    /// Repo-relative files this pass asked a helper for and did not read: the
    /// whole request when retrieval was cut, or the files of a language whose
    /// helper degraded. Not indexed, so the next pass asks for them again.
    unread_files: Vec<String>,
    /// Distinct machine-generated files this pass re-parsed and dropped. A
    /// reused entry was filtered when it was first retrieved.
    generated_skipped: usize,
    /// Languages with a candidate this pass served from a current index
    /// entry: read by an earlier pass, so read for this one.
    indexed_langs: std::collections::BTreeSet<Lang>,
    /// How a hook pass read the changed files of each narrowed language,
    /// one line each, for `--verbose`.
    narrowed_read: Vec<String>,
}

impl IncrementalScan {
    /// The warm pass over a tree with no supported source: everything zero,
    /// nothing degraded, and the flag that makes the emptiness explainable.
    fn no_source() -> Self {
        Self {
            sites: Vec::new(),
            repo_cfg: rvl_core::RepoConfig::default(),
            reused_files: 0,
            retrieved_files: 0,
            degraded_note: None,
            reparsed_files: Vec::new(),
            lang_degraded: Vec::new(),
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            no_supported_sources: true,
            unread_files: Vec::new(),
            generated_skipped: 0,
            indexed_langs: Default::default(),
            narrowed_read: Vec::new(),
        }
    }
}

/// Core of the warm path, retriever-agnostic so a fake can drive it in tests:
/// hash-gate `candidates`, reuse indexed packets for the unchanged, retrieve the
/// changed via `retrieve`, re-index what came back (unless degraded), and merge.
fn incremental_sites<F>(
    index: &rvl_index::PacketIndex,
    root: &Path,
    candidates: &[PathBuf],
    retrieve: F,
) -> anyhow::Result<IncrementalScan>
where
    F: FnOnce(&[PathBuf]) -> anyhow::Result<RetrieveResult>,
{
    // A C/C++ entry must say which headers it saw; one that predates that
    // record is retrieved again rather than trusted.
    let plan = index.plan_reload_with(candidates, |f| lang_of_path(f) == Some(Lang::CCpp));
    let reparsed_files: Vec<String> = plan
        .changed
        .iter()
        .map(|f| repo_relative(root, f))
        .collect();

    // Reuse indexed packets for the unchanged files. An entry flagged as a
    // skipped test file is reused like any other (it has no packets) and
    // counted, so the COVERAGE line describes the repository, not the delta.
    let mut reused = Vec::new();
    let mut indexed_langs = std::collections::BTreeSet::new();
    let mut test_skips: std::collections::BTreeMap<Lang, usize> = Default::default();
    let mut count_skip = |f: &Path| {
        if let Some(lang) = lang_of_path(f) {
            *test_skips.entry(lang).or_default() += 1;
        }
    };
    // Likewise an entry flagged as parsed only partly: its
    // packets are reused, and it is counted, or the unit reads as a clean
    // parse on every pass after the one that parsed it.
    let mut incompletes: std::collections::BTreeMap<Lang, Vec<String>> = Default::default();
    let mut count_incomplete = |f: &Path| {
        if let Some(lang) = lang_of_path(f) {
            incompletes
                .entry(lang)
                .or_default()
                .push(repo_relative(root, f));
        }
    };
    for f in &plan.unchanged {
        let h = rvl_index::hash_file(f)?;
        if let Some(cached) = index.planned(f, &h)? {
            indexed_langs.extend(lang_of_path(f));
            if cached.test_skipped {
                count_skip(f);
            }
            if cached.parse_incomplete {
                count_incomplete(f);
            }
            reused.extend(cached.sites);
        }
    }
    let reused_files = plan.unchanged.len();

    // Retrieve the changed files (skip the helper entirely when nothing changed).
    let rr = if plan.changed.is_empty() {
        RetrieveResult::default()
    } else {
        retrieve(&plan.changed)?
    };

    // The changed files the helpers declined to read as test material, by
    // the repo-relative path they emit. Counted whether or not this pass
    // re-indexes: the helper did say so.
    let skipped_now: std::collections::BTreeSet<&str> = rr
        .repo_cfg
        .test_files_skipped_paths
        .iter()
        .map(String::as_str)
        .collect();
    // The changed files the helper parsed only partly, named the same way.
    let incomplete_now: std::collections::BTreeSet<&str> = rr
        .repo_cfg
        .parse_incomplete_paths
        .iter()
        .map(String::as_str)
        .collect();
    for f in &plan.changed {
        let rel = repo_relative(root, f);
        if skipped_now.contains(rel.as_str()) {
            count_skip(f);
        }
        if incomplete_now.contains(rel.as_str()) {
            count_incomplete(f);
        }
    }

    // Re-index the freshly retrieved files so the next pass reuses them. Only
    // when NOT degraded: recording a file we did not actually retrieve would
    // make the next run skip it.
    let degraded = rr.degraded_note.is_some();
    let unread_files: Vec<String> = plan
        .changed
        .iter()
        .filter(|f| degraded || lang_of_path(f).is_some_and(|l| rr.degraded_langs.contains(&l)))
        .map(|f| repo_relative(root, f))
        .collect();
    let mut indexed = 0usize;
    let includes = includes_by_tu(&rr.repo_cfg);
    if !degraded {
        for f in &plan.changed {
            // a file whose LANGUAGE degraded was never read, so
            // recording it as scanned-with-zero-packets would let the next run
            // reuse that emptiness, skip the helper, and report clean over
            // unread code. Same rule as `degraded` above, one granularity down.
            if lang_of_path(f).is_some_and(|l| rr.degraded_langs.contains(&l)) {
                continue;
            }
            let rel = repo_relative(root, f);
            // A skipped test file is recorded AS skipped, not as scanned with
            // zero packets: the two are the same to `get`, and the next pass
            // has to count this one.
            if skipped_now.contains(rel.as_str()) {
                let h = rvl_index::hash_file(f)?;
                index.put_test_skipped(f, &h)?;
                indexed += 1;
                continue;
            }
            // The per-TU shard: for a C/C++ TU, its own sites plus those in
            // the headers it includes, invalidated by a change to any of them.
            let headers = includes.get(rel.as_str());
            let deps: Vec<PathBuf> = headers
                .map(|hs| hs.iter().map(|h| root.join(h)).collect())
                .unwrap_or_default();
            let h = rvl_index::hash_file(f)?;
            let shard = shard_of(&rel, &rr.sites, headers);
            // A unit parsed only partly is recorded AS incomplete, with the
            // packets that did resolve: the next pass reuses them and has to
            // count this one too.
            let facts = facts_in(&rr.repo_cfg, &rel);
            if incomplete_now.contains(rel.as_str()) {
                index.put_incomplete_with_deps(f, &h, &shard, &deps, &facts)?;
            } else {
                index.put_with_deps(f, &h, &shard, &deps, &facts)?;
            }
            indexed += 1;
        }
    }
    let retrieved_files = if degraded { 0 } else { indexed };

    let sites = merge_on_site_key(reused, rr.sites);
    Ok(IncrementalScan {
        sites,
        repo_cfg: rr.repo_cfg,
        reused_files,
        retrieved_files,
        degraded_note: rr.degraded_note,
        reparsed_files,
        // Filled in by the caller that owns the retriever handle; this function
        // is retriever-agnostic so a fake can drive it in tests.
        lang_degraded: Vec::new(),
        test_files_skipped: test_skips
            .into_iter()
            .map(|(lang, count)| render::TestFilesSkipped {
                lang: lang.to_string(),
                count,
            })
            .collect(),
        parse_incomplete: incompletes
            .into_iter()
            .map(|(lang, paths)| parse_incomplete_row(Some(lang), paths))
            .collect(),
        dependencies_uninstalled: rr.dependencies_uninstalled,
        // This function is only reached with a candidate set in hand; the
        // no-source case short-circuits in `incremental_scan_pass`.
        no_supported_sources: false,
        unread_files,
        // Filled in by the caller that owns the retriever handle.
        generated_skipped: 0,
        indexed_langs,
        narrowed_read: Vec::new(),
    })
}

/// Run one warm incremental pass: hash-gate the candidate sources, reuse indexed
/// packets, and budget-retrieve the changed files. Shared by `scan --incremental`
/// and `report --incremental` so both assemble sites the same way.
///
/// `scope`, when given, is the gate's changed set (repo-relative): only those
/// files, plus the C/C++ TUs that include a header in it, are hash-gated and
/// retrieved. See [`scoped_candidates`].
///
/// `hook` narrows TypeScript and Java: when the index holds every other file
/// of the language at its current content, tsindex reads only the changed
/// files and what they import, javaindex parses only the changed files and
/// loads the classes they use, and the index supplies the rest of the
/// construction facts ([`indexed_facts`]).
#[allow(clippy::too_many_arguments)]
fn incremental_scan_pass(
    index_dir: &std::path::Path,
    cache_dir: &std::path::Path,
    path: &std::path::Path,
    strict: bool,
    limits: &budget::Limits,
    scope: Option<&std::collections::BTreeSet<String>>,
    hook: bool,
    progress: &indicatif::ProgressBar,
) -> anyhow::Result<IncrementalScan> {
    // PREFLIGHT THE ROOT BEFORE READING THE EMPTY SET AS BENIGN.
    // `walk_source_files` swallows every `read_dir` error by
    // design — one unreadable subdirectory must not abort a scan — so a typo'd
    // path, a deleted worktree or a root we lack permission on arrives here as
    // an empty Vec that is INDISTINGUISHABLE from "this repo has no supported
    // language". Making the empty set a clean pass without this check would
    // trade a false alarm for a silent one, which is the failure shape of
    // So: the walk not FINDING anything is benign; the walk
    // being unable to LOOK is still a hard error.
    ensure_scannable_root(path)?;
    let candidates = walk_source_files(path);
    if candidates.is_empty() {
        // NO SUPPORTED SOURCE IS NOT AN ERROR, the same
        // principle an earlier change already settled on the full-scan path (see
        // `resolve_packet_stream` and its `a_repo_with_no_source_still_scans_
        // its_config` / `an_empty_dir_no_longer_fails_for_having_no_source`
        // tests). There is no file for any retriever to read, so NO helper is
        // needed and nothing can fail: docs repos, terraform/YAML repos, shell
        // repos and any polyglot repo before its first Go/Py/TS/Rust/C file
        // lands. `hook install` writes `--incremental --changed-only` into
        // .git/hooks/pre-commit, so bailing here failed EVERY commit in those
        // repos with a scanner error rather than a finding.
        //
        // The index is deliberately NOT opened: it is a retrieval cache, and
        // with nothing to retrieve or reuse a cache fault is not a fact about
        // this commit. The caller still runs the content, config and structure
        // lanes over the live tree, so a secret in a docs repo still blocks.
        return Ok(IncrementalScan::no_source());
    }

    // Taken before any file is read: an edit during the pass then makes the
    // next pass's fingerprint differ, and its entries a miss.
    let tree = rvl_index::tree_fingerprint(path, &[index_dir, cache_dir]);
    let index = progress
        .suspend(|| open_pass_index(index_dir))?
        .with_tree(tree);
    // A file the change deletes takes its packets and facts with it.
    for rel in scope.into_iter().flatten() {
        let gone = path.join(rel);
        if !gone.exists() {
            index.remove(&gone)?;
        }
    }
    let candidates = pass_candidates(&index, path, candidates, scope)?;
    let name = snapshot_name(path);
    let root = path.to_path_buf();
    let limits = *limits;

    // Shared with the retriever so degradations survive its move into the
    // budget thread.
    let lang_degraded: std::sync::Arc<std::sync::Mutex<Vec<LangDegradation>>> = Default::default();
    let collector = std::sync::Arc::clone(&lang_degraded);
    // The languages this pass ASKED a helper for -- half the denominator
    // `retrieval_verdict` needs, recorded where the question is actually put.
    // Shared for the same reason `lang_degraded` is: the
    // closure is `FnOnce` and moves.
    let asked: std::sync::Arc<std::sync::Mutex<std::collections::BTreeSet<Lang>>> =
        Default::default();
    let asked_w = std::sync::Arc::clone(&asked);
    // What the helpers said about the dependency trees they resolved against;
    // the retriever moves into the budget thread, so this is the handle that
    // outlives it.
    let dependencies: std::sync::Arc<std::sync::Mutex<Vec<render::DependenciesUninstalled>>> =
        Default::default();
    let generated: std::sync::Arc<std::sync::atomic::AtomicUsize> = Default::default();
    let generated_w = std::sync::Arc::clone(&generated);
    let bar = progress.clone();
    // Whether each narrowed language the change holds was narrowed.
    let mut narrow_plan: Vec<(Lang, bool)> = Vec::new();
    let narrow_plan_w = &mut narrow_plan;
    let narrow_refused: std::sync::Arc<std::sync::Mutex<Vec<Lang>>> = Default::default();
    let narrow_refused_w = std::sync::Arc::clone(&narrow_refused);
    let index_r = &index;
    let mut scan = incremental_sites(&index, path, &candidates, move |changed| {
        if let Ok(mut g) = asked_w.lock() {
            *g = langs_of_paths(changed);
        }
        let mut indexed = std::collections::BTreeMap::new();
        for lang in NARROWED_LANGS.into_iter().filter(|_| hook) {
            if !changed.iter().any(|p| lang_of_path(p) == Some(lang)) {
                continue;
            }
            let facts = indexed_facts(index_r, &root, changed, lang)?;
            narrow_plan_w.push((lang, facts.is_some()));
            if let Some(facts) = facts {
                indexed.insert(lang, facts);
            }
        }
        // THE CHANGE IS READ WHOLE. This pass used to cap retrieval at 10 s
        // and fall back to the reused portion. A helper loads the whole
        // program before it filters to `--files`, so the cap measured helper
        // start-up, not the change: a cold index was never built, and a
        // TypeScript or Rust commit of a few files came back with no sites.
        // Retrieval now runs under the scan's own limits, like a full scan,
        // and the index it fills makes the next pass read only new content.
        let retriever = HelperRetriever {
            degraded: std::sync::Arc::clone(&collector),
            dependencies_uninstalled: std::sync::Arc::clone(&dependencies),
            generated_skipped: std::sync::Arc::clone(&generated_w),
            root: root.clone(),
            name: name.clone(),
            limits,
            indexed,
            narrow_refused: std::sync::Arc::clone(&narrow_refused_w),
        };
        if changed.len() >= COLD_READ_NOTE_FILES {
            bar.suspend(|| {
                eprintln!(
                    "incremental: reading {} file(s) the packet index has not seen; \
                     later runs reuse them",
                    changed.len()
                )
            });
        }
        let changed_owned = changed.to_vec();
        let changed_len = changed_owned.len();
        let cap = limits.remaining().unwrap_or(std::time::Duration::MAX);
        let outcome = run_with_budget(cap, move || retriever.retrieve_full(&changed_owned));
        let mut rr = resolve_budgeted(outcome, strict, changed_len, limits.budget())?;
        // Carry the per-language degradations into the re-indexing decision.
        // Read here rather than inside `retrieve_full` because
        // this is the last point that still owns the collector handle and the
        // first that has a `RetrieveResult` to put them on.
        if let Ok(g) = collector.lock() {
            rr.degraded_langs = g.iter().map(|d| d.lang).collect();
        }
        if let Ok(mut g) = dependencies.lock() {
            rr.dependencies_uninstalled = std::mem::take(&mut g);
        }
        Ok(rr)
    })?;
    if let Ok(mut g) = lang_degraded.lock() {
        scan.lang_degraded = std::mem::take(&mut g);
    }
    scan.generated_skipped = generated.load(std::sync::atomic::Ordering::Relaxed);
    let refused = narrow_refused
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    scan.narrowed_read = narrow_plan
        .iter()
        .map(|&(lang, narrowed)| narrowed_read_line(lang, narrowed, refused.contains(&lang)))
        .collect();
    // The other half: a language whose candidates came out of the index at
    // their current hash was read, by an earlier pass. Counting only the
    // re-parsed files made a repeat of the same scan see just the language
    // that failed, and call a scan that read code one that read none.
    let attempted = asked
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .union(&scan.indexed_langs)
        .count();
    apply_retrieval_policy(&mut scan, attempted, strict)?;
    refuse_unread_files(strict, &scan.parse_incomplete)?;
    Ok(scan)
}

/// The candidates a pass hash-gates: every walked source when unscoped, the
/// change and its dependents when scoped (see [`scoped_candidates`]).
fn pass_candidates(
    index: &rvl_index::PacketIndex,
    root: &Path,
    walked: Vec<PathBuf>,
    scope: Option<&std::collections::BTreeSet<String>>,
) -> anyhow::Result<Vec<PathBuf>> {
    match scope {
        Some(scope) => scoped_candidates(index, root, walked, scope),
        None => Ok(walked),
    }
}

/// The scope a warm pass retrieves under: the git changed set under
/// `--changed-only`, and none otherwise. Scoping is a property of
/// `--changed-only`; an unscoped pass still re-parses everything stale.
fn retrieval_scope(
    resolved: &anyhow::Result<changed::ChangedSet>,
    changed_only: bool,
) -> Option<std::collections::BTreeSet<String>> {
    match resolved {
        Ok(cs) if changed_only => Some(changed_set(&cs.files)),
        _ => None,
    }
}

/// The candidates a change-scoped pass hash-gates: the walked sources in
/// `scope`, plus every TU the index knows to include a header in `scope`.
///
/// THE INDEX'S STALENESS IS NOT THE CHANGE. Without this, a `--changed-only`
/// pass re-parsed every file whose hash differed from the index and filtered
/// to the changed set only afterwards. In a long-lived checkout whose index
/// was last warmed thousands of files ago, a 3-file commit asked the helpers
/// for all of them, hit the retrieval cap, and the gate failed open having
/// scanned nothing. Every site outside the changed set is dropped by the gate
/// anyway, so retrieving it bought nothing; the files left stale are re-parsed
/// by the next unscoped pass or background warm.
fn scoped_candidates(
    index: &rvl_index::PacketIndex,
    root: &Path,
    walked: Vec<PathBuf>,
    scope: &std::collections::BTreeSet<String>,
) -> anyhow::Result<Vec<PathBuf>> {
    // Headers are not walked (no helper reads one), so the changed set names
    // them directly; they only serve to pull in the TUs that include them.
    let mut unknown_header = false;
    let mut dependents = Vec::new();
    for rel in scope {
        let header = root.join(rel);
        if is_c_header(&header) {
            let tus = index.dependents(&header)?;
            unknown_header |= tus.is_empty();
            dependents.extend(tus);
        }
    }
    let mut out: Vec<PathBuf> = walked
        .into_iter()
        // A header no indexed TU includes may still be included by a TU the
        // index has not seen, so every C/C++ TU stays a candidate: fresh ones
        // are reused, which is what a warm index makes cheap.
        .filter(|p| {
            scope.contains(&repo_relative(root, p))
                || (unknown_header && lang_of_path(p) == Some(Lang::CCpp))
        })
        .collect();
    // The index keys its entries by canonical path; dedupe on that spelling so
    // a TU both changed and included is retrieved once.
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let mut listed: std::collections::HashSet<PathBuf> = out.iter().map(|p| canon(p)).collect();
    for tu in dependents {
        if listed.insert(canon(&tu)) {
            out.push(tu);
        }
    }
    Ok(out)
}

/// The distinct languages a set of files would be retrieved as. The
/// denominator for `retrieval_verdict` on the warm path.
fn langs_of_paths(files: &[PathBuf]) -> std::collections::BTreeSet<Lang> {
    files.iter().filter_map(|p| lang_of_path(p)).collect()
}

/// Apply the SAME retrieval policy the full path applies.
///
/// THE BUG: the incremental path collected `lang_degraded` and rendered it as
/// per-language COVERAGE lines, but never ran it through `retrieval_verdict`,
/// so the one case that function calls fatal at any strictness -- every
/// attempted language degraded, i.e. nothing was scanned at all -- arrived at
/// the footer indistinguishable from a clean scan. Reproduced by hand: a repo
/// whose only language is Python, an unbounded `requests.get` staged, no
/// `python3` on PATH, and the gate `hook install` writes printed
/// "0 advisory - commit clean", exit 0. With `python3` present the identical
/// commit was blocked. This is the third instance in this gate path (after
/// earlier changes) of "nothing was scanned" and "nothing was wrong" rendering
/// alike, and the loudest: the other two failed commits that should have
/// passed, which gets noticed in seconds; this one passes commits that should
/// have blocked, which is never noticed at all.
///
/// The DENOMINATOR is the code the scan was asked about (the changed set
/// under `--changed-only`, else the repository): the languages this pass
/// asked a helper for, plus those whose candidates came out of a CURRENT
/// index entry. Those were read by an earlier pass, which is a
/// real scan, not a gap. Counting only the re-parsed files made the same
/// commit scan answer twice: a Go + Python change with no `go` read Python on
/// the first run and exited 0, then reused Python on the second, saw only the
/// failed Go, and exited 4.
///
/// The note is APPENDED rather than assigned: `resolve_budgeted` may already
/// have recorded a wall-budget degradation, and the two are independent facts
/// about the same pass.
fn apply_retrieval_policy(
    scan: &mut IncrementalScan,
    attempted: usize,
    strict: bool,
) -> anyhow::Result<()> {
    // `?` is the fail-CLOSED half and is load-bearing: `--strict` promises CI
    // a whole answer or none, and it was being bypassed here along with
    // everything else.
    let Some(note) = retrieval_verdict(attempted, &scan.lang_degraded, strict)? else {
        return Ok(());
    };
    scan.degraded_note = Some(match scan.degraded_note.take() {
        Some(prev) => format!("{prev}; {note}"),
        None => note,
    });
    Ok(())
}

/// The argv a detached reindex child re-runs: everything except `--detach`
/// itself, or the respawn would fork forever.
fn strip_detach_args<I: IntoIterator<Item = String>>(args: I) -> Vec<String> {
    args.into_iter().filter(|a| a != "--detach").collect()
}

/// Where a detached reindex child writes its output. One well-known path, so
/// "the background warm did nothing" is always answerable.
fn detached_log_path(cache_dir: &std::path::Path) -> PathBuf {
    cache_dir.join("reindex.log")
}

/// The size past which the detached reindex log is rotated at the next spawn.
/// A warm writes about a kilobyte, so this is roughly a thousand commits of
/// history before the oldest generation is dropped.
const DETACHED_LOG_CAP: u64 = 1024 * 1024;

/// Where the previous generation of the detached reindex log is kept.
fn rotated_log_path(log_path: &std::path::Path) -> PathBuf {
    let mut name = log_path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

/// Keep the detached reindex log bounded: once it is over `cap`, move it to
/// `reindex.log.1` (replacing the generation before it) so the next spawn
/// starts a fresh file. One line per post-commit warm, forever, is otherwise
/// a file that only grows.
///
/// A rename, never a truncate. Two warms can be alive at once, and a warm
/// that is still writing keeps its handle on the renamed file, so its output
/// lands whole in `reindex.log.1` instead of being cut in half.
///
/// Best effort on purpose: a log that cannot be rotated is appended to as
/// before. Refusing to start the warm over housekeeping would trade a large
/// file for a stale index.
fn rotate_detached_log(log_path: &std::path::Path, cap: u64) {
    let over_cap = std::fs::metadata(log_path).is_ok_and(|m| m.len() > cap);
    if over_cap {
        std::fs::rename(log_path, rotated_log_path(log_path)).ok();
    }
}

/// How long a background warm waits for a busy index. Generous on purpose:
/// it runs behind a commit with nobody watching, so waiting out a concurrent
/// scan costs nothing while giving up loses the entire reindex.
const INDEX_WARM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Open the packet index under `index_dir`, reporting on stderr when it had
/// to be rebuilt from an older on-disk format. Every command opens the index
/// through here, so a cold scan after an upgrade always has a stated cause.
fn open_packet_index(
    index_dir: &Path,
    timeout: std::time::Duration,
) -> anyhow::Result<rvl_index::PacketIndex> {
    let path = index_dir.join("packets.redb");
    let index = rvl_index::PacketIndex::open_with_timeout(&path, timeout)?;
    if index.rebuilt_from_old_format() {
        eprintln!(
            "note: the packet index at {} was in an older on-disk format and was rebuilt empty; the next scan refills it",
            path.display()
        );
    }
    Ok(index)
}

/// The index a scan pass reads. A busy one (another rvl process holds it: a
/// scan, or the background reindex a cut hook scan starts) does not fail
/// the scan: the pass reads without it, retrieving every candidate itself and
/// recording nothing. That is slower, not less complete, so it is a note and
/// not a degradation; a budget cut on the way is reported as any other.
/// `rvl index ...` opens through [`open_packet_index`] and still fails busy.
fn open_pass_index(index_dir: &Path) -> anyhow::Result<rvl_index::PacketIndex> {
    match open_packet_index(index_dir, rvl_index::DEFAULT_OPEN_TIMEOUT) {
        Err(e) if e.downcast_ref::<rvl_index::IndexBusy>().is_some() => {
            eprintln!("note: index busy: reading without it; another {BIN} process (a scan or a reindex) holds it");
            rvl_index::PacketIndex::in_memory()
        }
        opened => opened,
    }
}

/// Seed the packet index from a full scan's stream, so the next
/// `--incremental` pass reuses what this scan read instead of reading the
/// repository again. Before this only an incremental pass or `index init`
/// wrote the index, and a full scan followed by a warm one read everything
/// twice.
///
/// Only the files of a language whose helper read the whole tree are
/// recorded (`RetrievedStream::seedable`): a degraded or skipped language's
/// files stay unindexed, or the next pass would reuse an emptiness nobody
/// read. Each file is recorded the way `incremental_sites` records a
/// retrieved one: its shard, a skipped test file as skipped, a partial parse
/// as incomplete. `tree` is the fingerprint taken before the scan read the
/// code. Best effort: the index is a cache, so a busy or broken one is a
/// note, never a failed scan.
fn seed_packet_index(index_dir: &Path, root: &Path, tree: String, stream: &RetrievedStream) {
    if stream.seedable.is_empty() {
        return;
    }
    let seed = || -> anyhow::Result<usize> {
        let idx = open_packet_index(index_dir, rvl_index::DEFAULT_OPEN_TIMEOUT)?.with_tree(tree);
        let (sites, cfg, _) = rvl_core::parse_stream(&stream.text);
        let includes = includes_by_tu(&cfg);
        let paths = |v: &[String]| -> std::collections::HashSet<String> {
            v.iter().map(|f| normalize_rel(f)).collect()
        };
        let mut skipped = paths(&cfg.test_files_skipped_paths);
        skipped.extend(stream.tests_not_listed.iter().cloned());
        let incomplete = paths(&cfg.parse_incomplete_paths);
        // Grouped once: `shard_of` per file would scan every site per file.
        let mut by_file: std::collections::HashMap<&str, Vec<rvl_core::Site>> =
            std::collections::HashMap::new();
        for s in &sites {
            by_file
                .entry(s.file_path.as_str())
                .or_default()
                .push(s.clone());
        }
        let mut seeded = 0usize;
        for f in walk_source_files(root) {
            if !lang_of_path(&f).is_some_and(|l| stream.seedable.contains(&l)) {
                continue;
            }
            let rel = repo_relative(root, &f);
            let h = rvl_index::hash_file(&f)?;
            if skipped.contains(&rel) {
                idx.put_test_skipped(&f, &h)?;
                seeded += 1;
                continue;
            }
            let headers = includes.get(rel.as_str());
            let mut shard = by_file.get(rel.as_str()).cloned().unwrap_or_default();
            let mut deps = Vec::new();
            for hdr in headers.into_iter().flatten() {
                shard.extend(by_file.get(hdr).into_iter().flatten().cloned());
                deps.push(root.join(hdr));
            }
            let facts = facts_in(&cfg, &rel);
            if incomplete.contains(&rel) {
                idx.put_incomplete_with_deps(&f, &h, &shard, &deps, &facts)?;
            } else {
                idx.put_with_deps(&f, &h, &shard, &deps, &facts)?;
            }
            seeded += 1;
        }
        Ok(seeded)
    };
    match seed() {
        Ok(0) => {}
        Ok(n) => eprintln!("packet index: seeded {n} file(s); the next --incremental scan reuses them"),
        Err(e) => eprintln!("note: the packet index was not seeded ({e:#}); the next --incremental scan reads the files itself"),
    }
}

/// Start `rvl <args>` detached and return its pid and log path without waiting
/// for it: (on unix) in a new process group, so a terminal signal to the
/// commit never kills it.
///
/// The child's output goes to a log file, never to /dev/null. Nobody is
/// watching a detached warm, so discarding its stderr means a failed reindex
/// looks exactly like a successful one: the parent has already moved on.
fn spawn_detached(cache_dir: &Path, args: Vec<String>) -> anyhow::Result<(u32, PathBuf)> {
    let log_path = detached_log_path(cache_dir);
    if let Some(parent) = log_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    rotate_detached_log(&log_path, DETACHED_LOG_CAP);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .with_context(|| format!("opening detached reindex log at {}", log_path.display()))?;
    let log_err = log.try_clone()?;
    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log_err));
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let child = cmd.spawn()?;
    Ok((child.id(), log_path))
}

/// The reindex a hook scan cut by its budget starts for the `unread` files
/// (repo-relative), so the next commit over them reuses what it reads instead
/// of being cut again. The same command `rvl index reindex --detach` runs.
fn unread_reindex_argv(path: &Path, unread: &[String]) -> Vec<String> {
    vec![
        "index".into(),
        "reindex".into(),
        path.to_string_lossy().into_owned(),
        "--files".into(),
        unread.join(","),
        "--detach".into(),
    ]
}

/// `index init` / `index reindex`, both packet-stream and live modes.
///
/// Live mode (no --retrieved) is the background warm a post-commit hook
/// triggers: hash-gate the sources, re-retrieve ONLY the changed files
/// through the language helpers, store the fresh packets (with --detach, in
/// the background).
fn run_index_build(
    cfg: &Config,
    path: Option<PathBuf>,
    retrieved: Option<PathBuf>,
    files: Option<String>,
    detach: bool,
) -> anyhow::Result<ExitCode> {
    if detach {
        // Respawn ourselves without --detach, so the hook's shell never waits
        // on the warm.
        let args = strip_detach_args(std::env::args().skip(1));
        let (pid, log_path) = spawn_detached(&cfg.cache_dir, args)?;
        println!(
            "detached (pid {pid}): reindex continues in the background, logging to {}",
            log_path.display()
        );
        return Ok(ExitCode::SUCCESS);
    }

    if let Some(retrieved) = retrieved {
        let idx = open_packet_index(&cfg.index_dir, INDEX_WARM_TIMEOUT)?;
        let stream = std::fs::read_to_string(&retrieved)?;
        let (sites, cfg, skipped) = rvl_core::parse_stream(&stream);
        // Group by originating file so each entry is keyed by that
        // file's current content hash. A C/C++ TU that reported its includes
        // is one group with the sites of its headers, and records them as
        // dependencies.
        let includes = includes_by_tu(&cfg);
        let mut by_file: std::collections::BTreeMap<String, Vec<rvl_core::Site>> =
            std::collections::BTreeMap::new();
        for (tu, headers) in &includes {
            by_file.insert(tu.to_string(), shard_of(tu, &sites, Some(headers)));
        }
        for s in sites {
            if !includes.contains_key(s.file_path.as_str()) {
                by_file.entry(s.file_path.clone()).or_default().push(s);
            }
        }
        // A file parsed only partly is flagged, with whatever packets it
        // has, even none: the warm scan reading this index must not reuse it
        // as a clean parse.
        let incomplete: std::collections::BTreeSet<&str> = cfg
            .parse_incomplete_paths
            .iter()
            .map(String::as_str)
            .collect();
        for file in &incomplete {
            by_file.entry(file.to_string()).or_default();
        }
        let (mut indexed, mut missing, mut parse_incomplete) = (0usize, 0usize, 0usize);
        for (file, packets) in by_file {
            let path = PathBuf::from(&file);
            let deps: Vec<PathBuf> = includes
                .get(file.as_str())
                .map(|hs| hs.iter().map(PathBuf::from).collect())
                .unwrap_or_default();
            match rvl_index::hash_file(&path) {
                Ok(h) if incomplete.contains(file.as_str()) => {
                    idx.put_incomplete_with_deps(
                        &path,
                        &h,
                        &packets,
                        &deps,
                        &facts_in(&cfg, &file),
                    )?;
                    indexed += 1;
                    parse_incomplete += 1;
                }
                Ok(h) => {
                    idx.put_with_deps(&path, &h, &packets, &deps, &facts_in(&cfg, &file))?;
                    indexed += 1;
                }
                // The stream can name files this checkout does not
                // have (foreign corpus); count them, never fail.
                Err(_) => missing += 1,
            }
        }
        // The files the helper declined to read are flagged, not dropped, so
        // the warm scan reading this index can count them.
        let mut test_skipped = 0usize;
        for file in &cfg.test_files_skipped_paths {
            let path = PathBuf::from(file);
            match rvl_index::hash_file(&path) {
                Ok(h) => {
                    idx.put_test_skipped(&path, &h)?;
                    test_skipped += 1;
                }
                Err(_) => missing += 1,
            }
        }
        println!(
            "indexed {indexed} file(s) | test files skipped {test_skipped} | \
             parsed incompletely {parse_incomplete} | unreadable {missing} | \
             unparseable lines {skipped}"
        );
        return Ok(ExitCode::SUCCESS);
    }

    // Live mode: run the helpers ourselves over the changed files.
    let root = path
        .unwrap_or_else(|| PathBuf::from("."))
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("cannot resolve repository root: {e}"))?;
    let requested: Option<Vec<PathBuf>> = files.map(|list| {
        list.split(',')
            .filter(|f| !f.trim().is_empty())
            .map(|f| root.join(f.trim()))
            .collect()
    });
    // A run of cut hook scans starts one reindex per commit. Only one of
    // them runs the helpers; the others queue their files for it.
    let outcome = reindex_queue::run(&cfg.index_dir, requested.as_deref(), |batch| {
        reindex_live_pass(cfg, &root, batch)
    })?;
    if let reindex_queue::Outcome::Queued(n) = outcome {
        println!(
            "another reindex of this index is running; it reads {} before it exits",
            if n == 0 {
                "the whole tree".to_string()
            } else {
                format!("the {n} requested file(s)")
            }
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// One live reindex pass over `files` (`None`: every source file under
/// `root`), run while this process holds the reindex lock.
fn reindex_live_pass(cfg: &Config, root: &Path, files: Option<Vec<PathBuf>>) -> anyhow::Result<()> {
    // The warm waits a long time for a busy index. It is a background batch
    // job; losing the whole reindex because a status check held the lock for
    // a few milliseconds is the bug this timeout exists to prevent.
    let idx = open_packet_index(&cfg.index_dir, INDEX_WARM_TIMEOUT)?;
    let root = root.to_path_buf();
    let candidates: Vec<PathBuf> = match files {
        Some(files) => files,
        None => walk_source_files(&root),
    };
    let tree = rvl_index::tree_fingerprint(&root, &[&cfg.index_dir, &cfg.cache_dir]);
    let idx = idx.with_tree(tree);
    let candidates = with_header_dependents(&idx, candidates)?;
    anyhow::ensure!(
        !candidates.is_empty(),
        "no supported source files under {}; nothing to index",
        root.display()
    );

    let name = snapshot_name(&root);
    let degraded: std::sync::Arc<std::sync::Mutex<Vec<LangDegradation>>> = Default::default();
    let dependencies: std::sync::Arc<std::sync::Mutex<Vec<render::DependenciesUninstalled>>> =
        Default::default();
    let retriever = HelperRetriever {
        degraded: std::sync::Arc::clone(&degraded),
        dependencies_uninstalled: std::sync::Arc::clone(&dependencies),
        generated_skipped: Default::default(),
        root: root.clone(),
        name,
        // A hung helper must not outlive the warm: the default limits apply.
        limits: budget::Limits::resolve(&root, None, None, None),
        indexed: Default::default(),
        narrow_refused: Default::default(),
    };
    let scan = incremental_sites(&idx, &root, &candidates, |changed| {
        let (sites, repo_cfg) = retriever.retrieve_full(changed)?;
        // The background warm must not record a degraded language's files as
        // scanned either: a poisoned index outlives the run that
        // poisoned it, and this path runs behind a commit with nobody watching.
        let degraded_langs = degraded
            .lock()
            .map(|g| g.iter().map(|d| d.lang).collect())
            .unwrap_or_default();
        Ok(RetrieveResult {
            sites,
            repo_cfg,
            degraded_note: None,
            degraded_langs,
            dependencies_uninstalled: dependencies
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default(),
        })
    })?;
    // The skipped test files are flagged in the index for the warm scan to
    // count; this line is the only place a background warm can say so.
    let skipped: usize = scan.test_files_skipped.iter().map(|t| t.count).sum();
    // Likewise for the dependency state: the packets this run indexed were
    // resolved from import syntax, and the index itself does not record that.
    let uninstalled: usize = scan.dependencies_uninstalled.iter().map(|d| d.count).sum();
    // And for a file parsed only partly, which the index does flag.
    let incomplete: usize = scan.parse_incomplete.iter().map(|p| p.count).sum();
    println!(
        "reindexed: reused {} unchanged, retrieved {} changed{}{}{}",
        scan.reused_files,
        scan.retrieved_files,
        if skipped == 0 {
            String::new()
        } else {
            format!(
                ", {skipped} test file{} skipped (tests are not scanned for API surfaces)",
                if skipped == 1 { "" } else { "s" }
            )
        },
        if uninstalled == 0 {
            String::new()
        } else {
            format!(
                ", {uninstalled} workspace{} without installed dependencies",
                if uninstalled == 1 { "" } else { "s" }
            )
        },
        if incomplete == 0 {
            String::new()
        } else {
            format!(
                ", {incomplete} file{} parsed incompletely (parse errors; \
                 their call sites are a floor)",
                if incomplete == 1 { "" } else { "s" }
            )
        }
    );
    Ok(())
}

/// Which git question `--changed-only` asks, once the base-ref chain is folded
/// in.
///
/// THE THREE OUTCOMES, and why each is what it is:
///
/// * A HOOK NAMES THE QUESTION. `--hook pre-commit` reads the index and
///   `--hook pre-push` reads the pushed range; neither is a base-ref question,
///   so the chain cannot change what they ask. It reaches pre-push only as the
///   fallback for a branch with no upstream — the slot rvl-cli's `defaultBase`
///   occupies — so `--base` is honoured there instead of being a flag that
///   silently does nothing.
/// * A CONFIGURED BASE REF THAT RESOLVES gives `base...HEAD`. This is the
///   whole point: in a CI pull-request checkout the tree is CLEAN and HEAD is
///   the PR head, so the working-tree question below returns an empty set and
///   the gate exits 0 having read nothing.
/// * A CONFIGURED BASE REF THAT DOES NOT RESOLVE is a REFUSAL, not a fallback.
///   Falling back to the working tree here would reproduce the defect exactly:
///   the caller asked for base-relative scope, we could not compute it, and a
///   clean tree would report "no findings, exit 0" for a check that never ran.
///   rvl-cli refuses the same way (`FormatNoBaseRefDiagnostic`).
///
/// With NOTHING configured anywhere the working-tree question stands, which is
/// the honest answer at a keyboard and the one v2 has always given. That is a
/// deliberate divergence from rvl-cli, which refuses: rvl-cli's
/// `--changed-only` had no working-tree meaning to preserve. It does not
/// reopen the hole, because the environment this change is about always
/// populates the chain — `GITHUB_BASE_REF` is exported by every
/// `pull_request` event and `CI_MERGE_REQUEST_TARGET_BRANCH_NAME` by every
/// GitLab MR pipeline.
fn changed_mode(
    path: &std::path::Path,
    hook: Option<&str>,
    changed_only: bool,
    base_chain: &base_ref::Chain,
) -> anyhow::Result<changed::Mode> {
    match changed::Mode::from_hook(hook) {
        // Resolved LAZILY, per mode: pre-commit never asks the chain a
        // question, and it sits on a hook where every extra `git rev-parse` is
        // wall-clock the author pays on each commit.
        changed::Mode::PreCommit => Ok(changed::Mode::PreCommit),
        changed::Mode::PrePush { .. } => Ok(changed::Mode::PrePush {
            fallback_base: base_ref::resolve(path, base_chain).ok().map(|r| r.git_ref),
        }),
        // No hook: the base-relative question when there is a base ref.
        _ => match base_ref::resolve(path, base_chain) {
            Ok(r) => Ok(changed::Mode::BaseRange {
                base: r.git_ref,
                source: r.source.label().to_string(),
            }),
            // Configured and unreachable: refuse, loudly, and only when the
            // caller actually asked to be scoped. An unscoped `--incremental`
            // run never claimed a scope, so a shallow clone must not start
            // failing it.
            Err(base_ref::Unresolved::NoBaseRef(misses))
                if changed_only && base_chain.is_configured() =>
            {
                anyhow::bail!("{}", base_ref::diagnostic(&misses))
            }
            // Nothing configured, or not a git repo at all — the latter gets
            // the changed-set resolver's own, more specific refusal.
            Err(_) => Ok(changed::Mode::WorkingTree),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_scan_incremental(
    store: &CacheStore,
    keyset: &Keyset,
    cache_dir: &std::path::Path,
    index_dir: &std::path::Path,
    state_path: &std::path::Path,
    path: &std::path::Path,
    specs_file: Option<&std::path::Path>,
    judgments: Option<&std::path::Path>,
    tiers: TierFilter,
    out: Option<&std::path::Path>,
    color: Option<&str>,
    strict: bool,
    changed_only: bool,
    hook: Option<&str>,
    base_chain: &base_ref::Chain,
    blend: bool,
    limits: budget::Limits,
    verbose: bool,
) -> anyhow::Result<ExitCode> {
    let start = std::time::Instant::now();
    let progress = progress::scan();

    // THE CHANGED SET IS A GIT QUESTION. Resolved BEFORE the scan
    // so an unanswerable one costs nothing, and never from the packet index:
    // that index is a RETRIEVAL cache, and deriving "what changed" from it
    // made a cold cache mean "everything changed" -- the whole repo's
    // pre-existing findings gating the first commit after hook install.
    let mode = changed_mode(path, hook, changed_only, base_chain)?;
    let resolved = changed::resolve(path, mode);
    if changed_only {
        if let Err(e) = &resolved {
            // REFUSE, do not widen. Falling back to a full-repo gate here
            // would recreate the exact defect this fix removes, and a gate
            // that lies about its scope is worse than no gate
            // (cf. the --changed-only/--incremental guard in `run`).
            anyhow::bail!(
                "--changed-only: could not determine the changed set from git ({e:#}).\n  \
                 Refusing rather than gating on the whole repository: --changed-only exists \
                 so a commit is never failed over findings its author did not introduce.\n  \
                 Re-run without --changed-only for a full advisory scan."
            );
        }
    }

    // REFUSE A PARTIALLY STAGED FILE. The changed PATHS come
    // from the git index, but every lane reads working-tree bytes, so a file
    // that is staged and then edited again would be judged on content that is
    // not the content being committed: the scan passes one tree and git
    // commits another. This was a note on stderr; a gate that knows its
    // verdict is about the wrong bytes must not print one. An error (exit 1,
    // "never judged"), not EXIT_BLOCKED, and before the scan so it costs
    // nothing. `dirty` is only ever populated for the pre-commit mode.
    if let Ok(cs) = &resolved {
        if !cs.dirty.is_empty() {
            anyhow::bail!(
                "pre-commit: {} staged file(s) also have unstaged edits ({}).\n  \
                 rvl reads working-tree content, so the scan would judge bytes that are \
                 not the bytes being committed. Refusing rather than printing a verdict \
                 for the wrong content.\n  \
                 Either stage the rest (`git add <file>`), or set the unstaged edits \
                 aside for the commit (`git stash --keep-index`, then `git stash pop`).",
                cs.dirty.len(),
                cs.dirty.join(", ")
            );
        }
    }

    // RETRIEVE ONLY THE CHANGE. Under --changed-only the gate keeps nothing
    // outside the changed set, so the pass must not spend its retrieval cap
    // re-parsing the rest of the repository's index drift (see
    // `scoped_candidates`).
    let scope = retrieval_scope(&resolved, changed_only);
    progress::step(&progress, "Retrieving call sites");
    let scan = incremental_scan_pass(
        index_dir,
        cache_dir,
        path,
        strict,
        &limits,
        scope.as_ref(),
        hook.is_some(),
        &progress,
    )?;
    if verbose {
        for line in &scan.narrowed_read {
            progress.suspend(|| eprintln!("{line}"));
        }
    }
    let budget_cut = retrieval_cut_by_budget(
        &limits,
        scan.degraded_note.is_some() || !scan.lang_degraded.is_empty(),
    );
    // A HOOK FAILS OPEN WHEN ITS BUDGET CUTS IT. The installed hook runs the
    // scan with `exec`, so any nonzero exit stops the commit, and a commit
    // must not wait on a slow scan. The verdict line still says NOT CLEAN.
    // The unread files are read in the background, so the next commit over
    // them finds them indexed instead of being cut again.
    let hook_cut = hook.is_some() && budget_cut;
    // From here the budget bounds a hook scan's every step, not only its
    // retrieval: see `budget::Steps`.
    let mut steps = budget::Steps::new(limits, hook.is_some());
    steps.ended("retrieving call sites");
    if hook_cut && !scan.unread_files.is_empty() {
        let argv = strip_detach_args(unread_reindex_argv(path, &scan.unread_files));
        match spawn_detached(cache_dir, argv) {
            Ok((_, log)) => progress.suspend(|| {
                eprintln!(
                    "incremental: reading {} unread file(s) in the background (log: {})",
                    scan.unread_files.len(),
                    log.display()
                )
            }),
            // Failing to start the warm costs the next commit time, not this
            // one its verdict.
            Err(e) => progress.suspend(|| {
                eprintln!("incremental: could not start the background reindex: {e:#}")
            }),
        }
    }

    // SAY WHY THE LANGUAGE LANE IS EMPTY. A gate that prints an
    // empty report looks as broken as one that errors, so the no-source case
    // gets the same treatment the full-scan path gives it: a stated reason on
    // stderr and a COVERAGE roll-call built from the languages we DID see and
    // do not support. Without this the reader cannot tell "there was nothing to
    // scan" from "nothing got scanned" -- the distinction render_scan_output's
    // own degraded_note comment calls out.
    let lang_status: Vec<render::LangStatus> = if scan.no_supported_sources {
        progress.suspend(|| {
            eprintln!(
                "incremental: no supported source files under {} -- no retriever was needed; \
                 the content, config and structure lanes still ran over the tree",
                path.display()
            )
        });
        detect_unsupported(path)
            .into_iter()
            .map(|(name, count)| render::LangStatus {
                lang: name,
                state: render::LangState::Unsupported,
                detail: format!("{count} files"),
            })
            .collect()
    } else {
        // The incremental path reuses an index rather than running every
        // helper, so it has no roll-call to report.
        Vec::new()
    };
    // One-line reuse summary to stderr; the ladder itself goes to stdout.
    // "re-parsed" is the honest word: it counts what the INDEX had to reload,
    // which is independent of what the change touched.
    progress.suspend(|| {
        eprintln!(
            "incremental: reused {} files from index, re-parsed {} stale",
            scan.reused_files, scan.retrieved_files
        );
        if let Some(note) = &scan.degraded_note {
            eprintln!("incremental: degraded (fail-open): {note}");
        }
    });

    // The delta the gate and the agent lane are scoped to. Git when we have
    // it; the index's re-parse list only as an advisory fallback outside a git
    // work tree, which `changed_only` has already refused above.
    let changed_files = progress.suspend(|| match &resolved {
        Ok(cs) => {
            eprintln!("changed set: {} file(s) from {}", cs.files.len(), cs.source);
            cs.files.clone()
        }
        Err(e) => {
            eprintln!(
                "note: changed set unavailable from git ({e:#}); \
                 falling back to the index's re-parse list for advisory scoping only"
            );
            scan.reparsed_files.clone()
        }
    });

    // SCOPE TO THE CHANGE, at the SITE level and before triage.
    // Filtering the rendered ladder instead would leave
    // class site_counts describing the whole repo and, worse, leave the exit
    // code derived from unscoped findings -- the printed verdict and the
    // process status diverging is exactly an earlier change.
    let delta = changed_set(&changed_files);
    let scan_sites = if changed_only {
        scan.sites
            .into_iter()
            .filter(|s| site_is_changed(&s.file_path, &delta))
            .collect()
    } else {
        scan.sites
    };
    // What the change adds, line by line, for the construction rules that
    // block only what a change introduces. A diff git cannot give leaves
    // those rules advisory: it narrows the gate, never widens it.
    let added = match &resolved {
        Ok(cs) if changed_only => match changed::added_lines(path, cs) {
            Ok(a) => Some(a),
            Err(e) => {
                progress.suspend(|| {
                    eprintln!(
                        "note: the lines this change adds are unavailable from git ({e:#}); \
                         rules gated on an introduced site stay advisory"
                    )
                });
                None
            }
        },
        _ => None,
    };
    progress::step(&progress, "Resolving findings");
    let locked = Locked::new(Some(path));
    let (findings, mut items, sites, specs, server, empty_api_corpus, judgments, protective, rules) =
        findings_from_sites(
            store,
            keyset,
            scan_sites,
            &scan.repo_cfg,
            0,
            specs_file,
            judgments,
            tiers,
            Some(path),
            &locked,
            true,
            added.as_ref(),
            &progress,
        )?;
    steps.ended("resolving findings");
    // The content lane is cheap (one regex pass over the tree) and its rules
    // change with the binary, not the sources, so it runs FULL on every warm
    // scan rather than riding the packet index.
    // The content lane reads the live tree, so it needs the same scoping or a
    // secret in an untouched file reappears on every commit. Under
    // --changed-only it reads the changed files alone: the rest could add
    // nothing to the result, and reading them took a large repository's
    // pre-commit scan past its budget.
    let (content, safe) = content_items(path, changed_only.then_some(&delta));
    if verbose {
        progress.suspend(|| eprintln!("{}", safe_counts_line(&safe)));
    }
    items.extend(content);
    steps.ended("the content lane");
    progress::step(&progress, "Running structure and config lanes");
    // Incremental scans own the live tree, so the structure lane inventories
    // it directly (one bounded walk; there is no packet stream to ride). The
    // server-entry lane rode the packet index like every other site.
    //
    // Structure findings are REPO-level ("no test files for python"), so they
    // are not attributable to a change at all. Under --changed-only they are
    // dropped rather than shown: telling someone their one-line docs edit
    // failed because the repo has no JS tests is the disproportionality this
    // flag exists to remove.
    let StructureLane {
        ladder: mut structure,
        rows: structure_rows,
    } = if changed_only {
        StructureLane::default()
    } else {
        resolve_structure_lane(None, "", path)
    };
    // Config files are not content-hash indexed (parsing them is cheap): the
    // lane simply re-runs on every warm scan, so it can never be stale.
    let mut lane = config_lane::run(path, &specs, &snapshot_name(path));
    structure.extend(server_to_findings(&server, &lane.liveness_probes));
    if changed_only {
        // SCOPE THE GATE, NOT THE REPORT. A config finding is
        // usually a repo-wide FACT ("18 of 18 workflows declare permissions"),
        // and the config lane's whole value is that it sees every file rather
        // than a sample -- dropping the untouched ones would hide a
        // misconfiguration until someone happened to edit the file carrying it.
        // But failing a commit over a workflow the author never opened is the
        // disproportionality --changed-only exists to remove. So they stay
        // VISIBLE and become unable to block.
        for f in &mut lane.findings {
            let file = f.site.split_whitespace().next().unwrap_or("");
            let file = file.rsplit_once(':').map_or(file, |(p, _)| p);
            if !site_is_changed(file, &delta) {
                f.gate_exempt = true;
            }
        }
    }
    steps.ended("the structure and config lanes");
    // Hook-mode agent adjudication: runs AFTER the deterministic
    // pipeline is fully assembled, under its own consent + budget, over the
    // delta-scoped undecided sites only. Every failure path fails open; the
    // deterministic result above is never at risk. Its budget is held inside
    // what is left of the scan budget, and it does not start once that is
    // spent.
    // It prints as it goes, so the status line stands aside while it runs.
    let hook_agent = hook.and_then(|h| {
        steps
            .run_bounded("agent adjudication", |left| {
                progress.suspend(|| {
                    agent::run_hook_adjudication(
                        h,
                        path,
                        &changed_files,
                        &findings,
                        &sites,
                        &judgments,
                        &agent::telemetry_path_from_state(state_path),
                        env!("CARGO_PKG_VERSION"),
                        stdout_color(color),
                        left,
                    )
                })
            })
            .flatten()
    });
    let model = steps
        .run_bounded("the decision model", |left| {
            decision_lane(
                store,
                keyset,
                tiers,
                path,
                &findings,
                &sites,
                &specs,
                left,
                hook.is_some() || changed_only,
                &progress,
            )
        })
        .unwrap_or_else(|| decision_lane_not_started(path, &progress));
    // `--blend`: the same residue, whole repo, or the
    // changed set under --changed-only so the agent never sees files the
    // report is not about.
    let blended = blend.then(|| {
        progress::step(&progress, "Blending");
        blend::run(
            path,
            changed_only.then_some(changed_files.as_slice()),
            &findings,
            &sites,
            &judgments,
            stdout_color(color),
            &limits,
        )
    });
    // A HOOK SCAN THAT RAN PAST ITS BUDGET IS CUT BY IT, even when its code
    // was all read: it fails open like a cut retrieval, never reads as clean,
    // and names the step it ran over in.
    let (budget_cut, overran) = end_of_scan(&steps, budget_cut, limits.elapsed());
    refuse_overrun(strict, &limits, overran)?;
    let hook_cut = hook.is_some() && budget_cut;
    // The verdict names a language it could not read, as a full scan's does,
    // when that language has production code in what this scan was asked
    // about: the change under --changed-only, else the repository.
    let unread_langs = if changed_only {
        unread_changed_langs(path, &changed_files, &scan.lang_degraded)
    } else {
        unread_production_langs(path, &scan.lang_degraded)
    };
    progress.finish_and_clear();
    render_scan_output(
        state_path,
        path,
        &findings,
        &items,
        &sites,
        &protective,
        Some(&specs),
        &locked,
        Some(&rules),
        &structure,
        &structure_rows,
        Some(&lane),
        hook_agent.as_ref(),
        model.as_ref(),
        blended.as_ref(),
        out,
        color,
        start,
        &scan.lang_degraded,
        unread_langs,
        lang_status,
        Vec::new(),
        scan.degraded_note.clone(),
        // Reused packets were filtered when they were first retrieved, so
        // the count covers the files this pass re-parsed.
        scan.generated_skipped,
        0,
        empty_api_corpus,
        scan.test_files_skipped.clone(),
        scan.parse_incomplete.clone(),
        // Present only when this pass ran a helper that measures it: the
        // census is whole-repo, but a pass that re-parsed no file of that
        // language has none to report, and says nothing rather than zero.
        scan.repo_cfg.retrieval.clone(),
        scan.dependencies_uninstalled.clone(),
        render::GatedOperation::from_hook(hook),
        !hook_cut,
        budget_cut,
        overran,
        keyed_tier_skipped(tiers, specs_file),
    )
}

/// Resolve a finding id the way the ladder's hint promises: from the LAST
/// SCAN's persisted state. Only when no dev override flags are given -- an
/// explicit --retrieved/--specs-file/--judgments asks for a live re-scan of
/// exactly those inputs, and gets one.
fn finding_from_last_scan(
    state_path: &std::path::Path,
    id: &str,
    overridden: bool,
) -> Option<(render::Finding, String)> {
    if overridden {
        return None;
    }
    let ls = load_last_scan(state_path)?;
    let f = ls.findings.iter().find(|f| f.id == id)?.clone();
    Some((f, ls.root))
}

#[allow(clippy::too_many_arguments)]
fn run_explain(
    store: &CacheStore,
    keyset: &Keyset,
    tiers: TierFilter,
    state_path: &std::path::Path,
    id: &str,
    path: &std::path::Path,
    retrieved: Option<&std::path::Path>,
    specs_file: Option<&std::path::Path>,
    judgments: Option<&std::path::Path>,
    color: Option<&str>,
) -> anyhow::Result<ExitCode> {
    let overridden = retrieved.is_some() || specs_file.is_some() || judgments.is_some();
    // The id came from a ladder; the last scan's state is where it resolves.
    if let Some((f, root)) = finding_from_last_scan(state_path, id, overridden) {
        eprintln!("finding {id} from the last scan (of {root})");
        let incidents: Vec<(String, bool, String)> = Vec::new();
        print!(
            "{}",
            render::render_explain(&f, &incidents, stdout_color(color))
        );
        return Ok(ExitCode::SUCCESS);
    }
    // `explain` is lenient on purpose: it exists to resolve one finding id, so
    // a degraded language must not stop it printing the finding the user asked
    // about. Strictness belongs to `scan`, which is what gates.
    let stream = resolve_packet_stream(
        retrieved,
        path,
        false,
        false,
        false,
        &budget::Limits::resolve(path, None, None, None),
    )?;
    let locked = Locked::new(Some(path));
    let (_findings, mut items, _sites, specs, server, ..) = resolve_findings(
        store,
        keyset,
        &stream.text,
        specs_file,
        judgments,
        tiers,
        Some(path),
        &locked,
        false,
        &indicatif::ProgressBar::hidden(),
    )?;
    // Mirror the scan's content lane so a `secret.*` finding id resolves in
    // the live fallback too (skipped for --retrieved, same as scan).
    if retrieved.is_none() {
        items.extend(content_items(path, None).0);
    }
    let mut ladder_findings = triage_to_findings(&items, Some(&specs), &locked);
    ladder_findings.extend(resolve_structure_findings(retrieved, &stream.text, path));
    // Config-lane ids resolve here too: the fresh scan mirrors what the
    // ladder printed, config rows included.
    let lane = config_lane::run(path, &specs, &snapshot_name(path));
    ladder_findings.extend(server_to_findings(&server, &lane.liveness_probes));
    ladder_findings.extend(lane.findings);
    stamp_factors(&mut ladder_findings, Some(&specs));
    let Some(f) = ladder_findings.iter().find(|f| f.id == id) else {
        eprintln!(
            "no finding with id '{id}' in the last scan or in a fresh scan of {}; \
             ids come from `{BIN} scan` -- re-run it and use an id it prints",
            path.display()
        );
        return Ok(ExitCode::FAILURE);
    };
    // Named incident citations arrive from the corpus/judgment layer, which is
    // not yet wired; until then explain shows the structural evidence it has.
    let incidents: Vec<(String, bool, String)> = Vec::new();
    print!(
        "{}",
        render::render_explain(f, &incidents, stdout_color(color))
    );
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
fn run_suppress(
    store: &CacheStore,
    keyset: &Keyset,
    tiers: TierFilter,
    state_path: &std::path::Path,
    id: &str,
    path: Option<&std::path::Path>,
    reason: Option<&str>,
    expires: Option<&str>,
    retrieved: Option<&std::path::Path>,
    specs_file: Option<&std::path::Path>,
    judgments: Option<&std::path::Path>,
) -> anyhow::Result<ExitCode> {
    let overridden = retrieved.is_some() || specs_file.is_some() || judgments.is_some();
    let cwd = PathBuf::from(".");
    // Resolve the id from the last scan first (the hint's contract), falling
    // back to the live resolve -> triage pipeline explain uses. The waiver file
    // goes to an explicitly given path, else the recorded scan root, else cwd.
    let (found, target): (render::Finding, PathBuf) =
        match finding_from_last_scan(state_path, id, overridden) {
            Some((f, root)) => {
                let target = path.map(Path::to_path_buf).unwrap_or(PathBuf::from(root));
                (f, target)
            }
            None => {
                let scan_path = path.unwrap_or(&cwd);
                let stream = resolve_packet_stream(
                    retrieved,
                    scan_path,
                    false,
                    false,
                    false,
                    &budget::Limits::resolve(scan_path, None, None, None),
                )?;
                let locked = Locked::new(Some(scan_path));
                let (_findings, mut items, _sites, specs, server, ..) = resolve_findings(
                    store,
                    keyset,
                    &stream.text,
                    specs_file,
                    judgments,
                    tiers,
                    Some(scan_path),
                    &locked,
                    false,
                    &indicatif::ProgressBar::hidden(),
                )?;
                // Same content-lane mirror as explain's live fallback.
                if retrieved.is_none() {
                    items.extend(content_items(scan_path, None).0);
                }
                let mut ladder_findings = triage_to_findings(&items, Some(&specs), &locked);
                ladder_findings.extend(resolve_structure_findings(
                    retrieved,
                    &stream.text,
                    scan_path,
                ));
                let lane = config_lane::run(scan_path, &specs, &snapshot_name(scan_path));
                ladder_findings.extend(server_to_findings(&server, &lane.liveness_probes));
                ladder_findings.extend(lane.findings);
                let Some(f) = ladder_findings.iter().find(|f| f.id == id) else {
                    eprintln!(
                        "no finding with id '{id}' in the last scan or in a fresh scan of {}; \
                         ids come from `{BIN} scan` -- re-run it and use an id it prints",
                        scan_path.display()
                    );
                    return Ok(ExitCode::FAILURE);
                };
                (f.clone(), scan_path.to_path_buf())
            }
        };
    let f = &found;

    let w = waiver::Waiver {
        rule: f.class_rule.clone(),
        paths: vec![],
        expires: expires.unwrap_or("").trim().to_string(),
        reason: reason.unwrap_or("").trim().to_string(),
    };
    let file = target.join(".revelara.yaml");
    waiver::append_waiver(&file, &w)?;

    println!("waived rule `{}` (finding {})", f.class_rule, f.id);
    if !w.expires.is_empty() {
        println!("expires {}", w.expires);
    }
    println!("wrote {}", file.display());
    println!("this waiver is a local file; commit .revelara.yaml so your team shares it via git");
    Ok(ExitCode::SUCCESS)
}

/// The shape-only privacy report. Runs the SAME resolve->scan pipeline `scan`
/// uses to get findings + sites, then reduces to shape-only surfaces. Prints the
/// human-readable audit view by default, the exact JSON payload with `--json`,
/// and writes the JSON with `--out`. NEVER transmits: this shows/writes exactly
/// what a future upload would carry, nothing more.
#[allow(clippy::too_many_arguments)]
fn run_report(
    store: &CacheStore,
    keyset: &Keyset,
    index_dir: &std::path::Path,
    path: &std::path::Path,
    retrieved: Option<&std::path::Path>,
    specs_file: Option<&std::path::Path>,
    tiers: TierFilter,
    incremental: bool,
    json: bool,
    out: Option<&std::path::Path>,
    queue: bool,
) -> anyhow::Result<ExitCode> {
    // Reporting is local-only today: this command shows/writes the payload; it
    // does not transmit it.
    // The queue view is not the payload, so it does not claim to be.
    if !queue {
        eprintln!(
            "note: reporting is local-only; this shows exactly what a scan WOULD send \
             to the spec factory (shape + language + counts only), it does not \
             transmit anything"
        );
    }

    // Same resolve->scan pipeline scan uses, via the shared building blocks.
    let (findings, sites) = if incremental && retrieved.is_none() {
        // report is read-only and never blocks a workflow: fail-open (strict=false).
        let scan = incremental_scan_pass(
            index_dir,
            store.root(),
            path,
            false,
            &budget::Limits::resolve(path, None, None, None),
            None,
            false,
            &indicatif::ProgressBar::hidden(),
        )?;
        eprintln!(
            "incremental: reused {} files from index, retrieved {} changed",
            scan.reused_files, scan.retrieved_files
        );
        if let Some(note) = &scan.degraded_note {
            eprintln!("incremental: degraded (fail-open): {note}");
        }
        // Server-entry sites were partitioned out of `sites` inside the
        // pipeline: they are control-level spec questions, never candidates
        // for the shape-only API-surface report.
        let locked = Locked::new(Some(path));
        let (findings, _items, sites, ..) = findings_from_sites(
            store,
            keyset,
            scan.sites,
            &scan.repo_cfg,
            0,
            specs_file,
            None,
            tiers,
            Some(path),
            &locked,
            false,
            None,
            &indicatif::ProgressBar::hidden(),
        )?;
        (findings, sites)
    } else {
        let stream = resolve_packet_stream(
            retrieved,
            path,
            false,
            false,
            false,
            &budget::Limits::resolve(path, None, None, None),
        )?;
        let locked = Locked::new(Some(path));
        let (findings, _items, sites, ..) = resolve_findings(
            store,
            keyset,
            &stream.text,
            specs_file,
            None,
            tiers,
            Some(path),
            &locked,
            false,
            &indicatif::ProgressBar::hidden(),
        )?;
        (findings, sites)
    };

    if queue {
        let queue = report::build_queue(&sites, &findings);
        if json {
            println!("{}", serde_json::to_string_pretty(&queue)?);
        } else {
            print!("{}", render_queue_human(&queue));
        }
        return Ok(ExitCode::SUCCESS);
    }

    let report = report::build_report(&sites, &findings, env!("CARGO_PKG_VERSION"));
    let payload = serde_json::to_string_pretty(&report)?;

    if let Some(p) = out {
        std::fs::write(p, &payload)
            .with_context(|| format!("writing report JSON to {}", p.display()))?;
        eprintln!("wrote report payload to {}", p.display());
    }

    if json {
        // The exact payload the wire would carry: shape + counts, nothing else.
        println!("{payload}");
    } else {
        print!("{}", render_report_human(&report));
    }
    Ok(ExitCode::SUCCESS)
}

/// `report --combine`: read one report payload per repository and print the
/// surfaces ranked by how many repositories have them. Reads files only: no
/// scan, no cache, nothing transmitted. An input that cannot be read as a
/// report payload fails the command, because a skipped repository would
/// silently lower every count the ranking is made from.
fn run_report_combine(
    files: &[PathBuf],
    json: bool,
    out: Option<&std::path::Path>,
) -> anyhow::Result<ExitCode> {
    let mut reports = Vec::with_capacity(files.len());
    for f in files {
        let text = std::fs::read_to_string(f)
            .with_context(|| format!("reading report payload {}", f.display()))?;
        let report: report::Report = serde_json::from_str(&text).with_context(|| {
            format!(
                "{} is not a report payload (write one with `rvl report --out`)",
                f.display()
            )
        })?;
        reports.push(report);
    }
    let combined = report::combine_reports(&reports);
    let payload = serde_json::to_string_pretty(&combined)?;

    if let Some(p) = out {
        std::fs::write(p, &payload)
            .with_context(|| format!("writing combined report JSON to {}", p.display()))?;
        eprintln!("wrote combined report to {}", p.display());
    }
    if json {
        println!("{payload}");
    } else {
        print!("{}", render_combined_human(&combined));
    }
    Ok(ExitCode::SUCCESS)
}

/// The lines that state what was left out of a report and why. The surfaces
/// they count are not listed anywhere, so without these lines an excluded
/// surface would be invisible in the human view.
fn excluded_note(unresolved_sites: u32, internal_surfaces: u32, internal_sites: u32) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    if internal_surfaces > 0 {
        let _ = writeln!(
            s,
            "Not reported: {internal_surfaces} repo-internal surface(s) at {internal_sites} \
             site(s). The scanned repository declares them itself, so their names stay local."
        );
    }
    if unresolved_sites > 0 {
        let _ = writeln!(
            s,
            "Not reported: {unresolved_sites} site(s) whose client type did not resolve. \
             There is no API identity to report for them."
        );
    }
    s
}

/// The human-readable combined view: `repos  sites  lang  client_type.method`,
/// most widely shared first.
fn render_combined_human(c: &report::CombinedReport) -> String {
    use std::fmt::Write as _;
    const NO_LANG: &str = "-";
    let mut s = String::new();
    let _ = writeln!(
        s,
        "Unknown API surfaces across {} report(s), ranked by how many reports have each one.
",
        c.reports
    );
    if c.surfaces.is_empty() {
        s.push_str(
            "No unknown API surfaces in these reports.
",
        );
    } else {
        let rw = c
            .surfaces
            .iter()
            .map(|r| r.repo_count.to_string().len())
            .max()
            .unwrap_or(1)
            .max("repos".len());
        let w = c
            .surfaces
            .iter()
            .map(|r| r.site_count.to_string().len())
            .max()
            .unwrap_or(1)
            .max("sites".len());
        let lw = c
            .surfaces
            .iter()
            .map(|r| r.lang.len().max(NO_LANG.len()))
            .max()
            .unwrap_or(NO_LANG.len())
            .max("lang".len());
        let _ = writeln!(
            s,
            "  {:>rw$}  {:>w$}  {:<lw$}  surface",
            "repos", "sites", "lang"
        );
        let _ = writeln!(
            s,
            "  {:>rw$}  {:>w$}  {:<lw$}  -------",
            "-".repeat(rw),
            "-".repeat(w),
            "-".repeat(lw)
        );
        for r in &c.surfaces {
            let lang = if r.lang.is_empty() { NO_LANG } else { &r.lang };
            let _ = writeln!(
                s,
                "  {:>rw$}  {:>w$}  {:<lw$}  {}.{}",
                r.repo_count, r.site_count, lang, r.client_type, r.method
            );
        }
        let shared = c.surfaces.iter().filter(|r| r.repo_count > 1).count();
        let _ = writeln!(
            s,
            "
{} unknown API surface(s), {} in more than one report.",
            c.surfaces.len(),
            shared
        );
    }
    s.push_str(&excluded_note(
        c.unresolved_sites,
        c.repo_internal_surfaces,
        c.repo_internal_sites,
    ));
    s
}

/// The spec-authoring queue as a table: one row per finding with no spec, its
/// two gates and the lane they route it to. The header says that this is not
/// the payload, because it names surfaces the payload only counts.
fn render_queue_human(q: &report::AuthoringQueue) -> String {
    use rvl_core::authoring::Lane;
    use std::fmt::Write as _;
    const NO_LANG: &str = "-";
    const UNRESOLVED: &str = "(unresolved)";
    let mut s = String::new();
    s.push_str(
        "The spec-authoring queue: every finding with no spec, and where it goes.\n\
         LOCAL ONLY. This is not the report payload: it names the surfaces that this \
         repository declares itself, and it is never sent.\n\n\
         A finding gets a spec only if it is deterministic (the client type resolved, so a \
         rule has an identity to key on) and transferable (the API is not declared in this \
         repository). Every other finding goes to no spec and stays with the agent lenses.\n\n",
    );
    if q.entries.is_empty() {
        s.push_str("No findings without a spec: the queue is empty.\n");
        return s;
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    let w = q
        .entries
        .iter()
        .map(|e| e.site_count.to_string().len())
        .max()
        .unwrap_or(1)
        .max("sites".len());
    let lw = q
        .entries
        .iter()
        .map(|e| e.lang.len())
        .max()
        .unwrap_or(0)
        .max("lang".len());
    let nw = q
        .entries
        .iter()
        .map(|e| e.routing.lane.label().len())
        .max()
        .unwrap_or(0)
        .max("lane".len());
    let (dw, tw) = ("deterministic".len(), "transferable".len());
    let _ = writeln!(
        s,
        "  {:>w$}  {:<lw$}  {:<dw$}  {:<tw$}  {:<nw$}  surface",
        "sites", "lang", "deterministic", "transferable", "lane"
    );
    let _ = writeln!(
        s,
        "  {}  {}  {}  {}  {}  -------",
        "-".repeat(w),
        "-".repeat(lw),
        "-".repeat(dw),
        "-".repeat(tw),
        "-".repeat(nw)
    );
    for e in &q.entries {
        let lang = if e.lang.is_empty() { NO_LANG } else { &e.lang };
        // An unresolved client type is empty or `invalid type`. Neither reads
        // as a name in a table, so the row says what it is.
        let client_type = if e.routing.deterministic {
            e.client_type.as_str()
        } else {
            UNRESOLVED
        };
        let _ = writeln!(
            s,
            "  {:>w$}  {:<lw$}  {:<dw$}  {:<tw$}  {:<nw$}  {}.{}",
            e.site_count,
            lang,
            yes_no(e.routing.deterministic),
            yes_no(e.routing.transferable),
            e.routing.lane.label(),
            client_type,
            e.method
        );
    }
    let to_spec = q
        .entries
        .iter()
        .filter(|e| e.routing.lane == Lane::ApiSpec)
        .count();
    let _ = writeln!(
        s,
        "\n{} finding(s) with no spec: {} to the API spec lane (G1), {} to no spec.",
        q.entries.len(),
        to_spec,
        q.entries.len() - to_spec
    );
    s
}

/// The human-readable report: an explicit header stating precisely what would
/// leave and that it carries no source/paths, the
/// `site_count  lang  client_type.method` table, and a total-surface footer.
/// This visibility IS the privacy feature, so the table shows EVERY field the
/// payload carries — a column missing here would make the header a lie.
fn render_report_human(report: &report::Report) -> String {
    use std::fmt::Write as _;
    let mut s = String::new();
    s.push_str(
        "This is EXACTLY what a scan would send to the Revelara spec factory.\n\
         It contains ONLY API shape (client_type.method), the language that shape \
         was written in, and a per-surface count.\n\
         No source code, no file paths, no line numbers, nothing repo-identifying \
         ever leaves this machine.\n\n",
    );

    let excluded = excluded_note(
        report.unresolved_sites,
        report.repo_internal_surfaces,
        report.repo_internal_sites,
    );
    if report.surfaces.is_empty() {
        s.push_str("No unknown API surfaces: nothing would be reported.\n");
        s.push_str(&excluded);
        return s;
    }

    // Width each column to its widest cell for a clean table.
    const NO_LANG: &str = "-";
    let w = report
        .surfaces
        .iter()
        .map(|r| r.site_count.to_string().len())
        .max()
        .unwrap_or(1)
        .max("sites".len());
    let lw = report
        .surfaces
        .iter()
        .map(|r| r.lang.len().max(NO_LANG.len()))
        .max()
        .unwrap_or(NO_LANG.len())
        .max("lang".len());
    let _ = writeln!(
        s,
        "  {:>w$}  {:<lw$}  surface",
        "sites",
        "lang",
        w = w,
        lw = lw
    );
    let _ = writeln!(
        s,
        "  {:>w$}  {:<lw$}  -------",
        "-".repeat(w),
        "-".repeat(lw),
        w = w,
        lw = lw
    );
    let mut any_unstated = false;
    for r in &report.surfaces {
        let lang = if r.lang.is_empty() {
            any_unstated = true;
            NO_LANG
        } else {
            &r.lang
        };
        let _ = writeln!(
            s,
            "  {:>w$}  {:<lw$}  {}.{}",
            r.site_count,
            lang,
            r.client_type,
            r.method,
            w = w,
            lw = lw
        );
    }
    let _ = writeln!(
        s,
        "\n{} unknown API surface(s) would be reported.",
        report.surfaces.len()
    );
    if any_unstated {
        let _ = writeln!(
            s,
            "\"{NO_LANG}\" in the lang column: no language is claimed — either the \
             scanner did not resolve one,\nor the shape was seen in more than one \
             language and naming either would be wrong."
        );
    }
    s.push_str(&excluded);
    s
}

// --- skills distribution: install workflow skills/lenses into harnesses ---

/// Is `binary` a file on PATH? Used only to decide between running the
/// Claude Code registration commands and printing them for manual use.
fn binary_on_path(binary: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&paths).any(|d| d.join(binary).is_file())
}

/// Print a registration's commands in copy-pasteable form.
fn print_registration_commands(reg: &rvl_skills::harness::Registration) {
    for argv in &reg.commands {
        println!("  {} {}", reg.binary, argv.join(" "));
    }
}

/// Run the harness registration commands (e.g. `claude plugin marketplace
/// add`). The first command is cleanup and may fail harmlessly; any later
/// failure falls back to printing the remaining commands for manual use.
/// Returns whether the WHOLE sequence completed, which is what gates the
/// post-registration hook (Claude Code's stale-cache prune must not run
/// against a registry that was never updated).
fn run_registration(reg: &rvl_skills::harness::Registration) -> bool {
    for (i, argv) in reg.commands.iter().enumerate() {
        let result = std::process::Command::new(reg.binary).args(argv).output();
        let ok = match &result {
            Ok(out) => out.status.success(),
            Err(_) => false,
        };
        if ok || i == 0 {
            continue; // cleanup (i == 0) is best-effort: nothing to remove is fine
        }
        let detail = match result {
            Ok(out) => String::from_utf8_lossy(&out.stderr).trim().to_string(),
            Err(e) => e.to_string(),
        };
        eprintln!(
            "registration step '{} {}' failed: {detail}",
            reg.binary,
            argv.join(" ")
        );
        eprintln!("finish registration manually:");
        for argv in &reg.commands[i..] {
            eprintln!("  {} {}", reg.binary, argv.join(" "));
        }
        return false;
    }
    println!("registered with {}", reg.binary);
    true
}

/// Print one install's outcome and handle its registration step.
fn render_install_report(home: &Path, report: &rvl_skills::flow::InstallReport, no_register: bool) {
    let source = if report.from_cache {
        " (from cache)"
    } else {
        ""
    };
    println!(
        "installed {} skills {}{source}: {} file(s) at {}",
        report.harness,
        report.version,
        report.receipt.files_written,
        report.receipt.location.display()
    );
    for w in &report.warnings {
        eprintln!("  warning: {w}");
    }
    for n in &report.notes {
        println!("  {n}");
    }
    if let Some(reg) = &report.receipt.register {
        let registered = if no_register {
            println!("skipping registration (--no-register); to register manually:");
            print_registration_commands(reg);
            false
        } else if binary_on_path(reg.binary) {
            run_registration(reg)
        } else {
            println!(
                "'{}' not found on PATH; to register once it is:",
                reg.binary
            );
            print_registration_commands(reg);
            false
        };
        // Only after the harness's own registry actually moved: the prune
        // reads that registry to learn which version is live.
        if registered {
            if let Some(h) = rvl_skills::harness::by_name(&report.harness) {
                match h.post_register(home) {
                    Ok(Some(note)) => println!("  {note}"),
                    Ok(None) => {}
                    Err(e) => eprintln!("  warning: {e}"),
                }
            }
        }
    }
    if !report.receipt.note.is_empty() {
        println!("  {}", report.receipt.note);
    }
}

/// Install or update the named harness, or every relevant one when omitted
/// (install: detected harnesses; update: previously installed harnesses —
/// including v1 rvl-cli-recorded installs, which the update ADOPTS by
/// performing a normal v2 install — falling back to detection). Mirrors
/// `rvl plugin install/update`.
/// Map a `run_skills_install` failure count to the command exit code.
fn skills_exit(failed: usize) -> ExitCode {
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// Name the harnesses that left evidence on the machine and were still
/// passed over. A detection sweep that says nothing turns a wrong verdict
/// into an invisible one — the failure mode of an earlier change, where a
/// PATH-only harness produced "installed nothing" with no error.
fn print_near_misses(env: &rvl_skills::harness::DetectEnv) {
    for line in rvl_skills::harness::near_misses(env) {
        println!("  skipped {line}");
    }
}

/// Returns `(installed, failed)` counts so callers (the `skills`/`plugin`
/// arms, and `init`'s delegated plugin step) can distinguish "everything
/// installed", "some harness failed", and "nothing to do".
fn run_skills_install(
    env: &rvl_skills::flow::Env,
    harness: Option<String>,
    no_register: bool,
    update: bool,
) -> anyhow::Result<(Vec<String>, usize)> {
    let supported = || rvl_skills::harness::supported_names().join(", ");
    let targets: Vec<String> = match harness {
        Some(name) => {
            anyhow::ensure!(
                rvl_skills::harness::by_name(&name).is_some(),
                "unsupported harness: {name} (supported: {})",
                supported()
            );
            vec![name]
        }
        None => {
            let mut names: Vec<String> = if update {
                env.store.read_installed().keys().cloned().collect()
            } else {
                Vec::new()
            };
            if update {
                // Adopt v1 rvl-cli installs: an update targets them too, and
                // the resulting v2 install records them in rvl's store so
                // every later operation uses v2 records. A record rvl cannot
                // adopt is NAMED rather than dropped — silently discarding it
                // is how an upgraded user's install becomes unmanageable
                // without ever being told.
                for p in rvl_skills::v1::read_v1_installs(env.home) {
                    if rvl_skills::harness::by_name(&p.editor).is_none() {
                        eprintln!(
                            "note: rvl-cli recorded an install for {} at {}, which this \
                             version does not support; it is left untouched and still \
                             listed by '{BIN} plugin list'",
                            p.editor, p.location
                        );
                        continue;
                    }
                    if !names.contains(&p.editor) {
                        println!("adopting {} (installed by rvl-cli)", p.editor);
                        names.push(p.editor);
                    }
                }
            }
            if names.is_empty() {
                // Detection only runs when there is nothing recorded to
                // update; report it so a wrong detection is distinguishable
                // from a right one.
                let detect_env = rvl_skills::harness::DetectEnv::new(env.home);
                names = rvl_skills::harness::detect_installed(&detect_env);
                if names.is_empty() {
                    println!(
                        "No supported coding-agent harness detected (supported: {}).",
                        supported()
                    );
                    print_near_misses(&detect_env);
                    println!("Install one, or name it explicitly: {BIN} skills install <harness>");
                    return Ok((Vec::new(), 0));
                }
                println!(
                    "Detected {} coding-agent harness(es): {}",
                    names.len(),
                    names.join(", ")
                );
                print_near_misses(&detect_env);
                println!();
            }
            names
        }
    };

    let mut installed: Vec<String> = Vec::new();
    let mut failed = 0usize;
    for name in &targets {
        // by_name is total over `targets` by construction; skip defensively.
        let Some(h) = rvl_skills::harness::by_name(name) else {
            continue;
        };
        match rvl_skills::flow::install_one(env, h.as_ref()) {
            Ok(report) => {
                render_install_report(env.home, &report, no_register);
                installed.push(name.clone());
            }
            Err(e) => {
                eprintln!("{name}: {e}");
                failed += 1;
            }
        }
    }
    Ok((installed, failed))
}

/// Render the drift report, mirroring `rvl plugin list`'s UX.
fn render_skills_status(report: &rvl_skills::flow::StatusReport) {
    match (&report.served_version, &report.server_note) {
        (Some(v), _) => println!("Served plugin version: {v}"),
        (None, Some(note)) => println!("Served plugin version: unknown ({note})"),
        (None, None) => println!("Served plugin version: unknown"),
    }

    if report.harnesses.is_empty() {
        // v1-only installs still count as installed: the section below
        // renders them instead of a misleading "nothing installed".
        if report.v1_installs.is_empty() {
            println!("\nNo skills installed. Run '{BIN} skills install'.");
        }
    } else {
        println!("\nInstalled:");
        let mut drift = false;
        for h in &report.harnesses {
            let state = match &h.update_available {
                Some(v) => {
                    drift = true;
                    format!("update available: {v}")
                }
                None if report.served_version.is_some() => "up to date".to_string(),
                None => "server version unknown".to_string(),
            };
            println!(
                "  {:<10} {:<10} ({state})  {}",
                h.harness, h.installed_version, h.location
            );
        }
        if drift {
            println!("\nRun '{BIN} skills update' to upgrade.");
        }
    }

    if !report.v1_installs.is_empty() {
        println!("\nInstalled by rvl-cli (v1 records):");
        for p in &report.v1_installs {
            println!("  {:<10} {:<10} {}", p.harness, p.version, p.location);
        }
        println!("Run '{BIN} plugin update' to adopt these into {BIN}.");
    }

    if !report.cached.is_empty() {
        println!("\nCached:");
        for c in &report.cached {
            println!(
                "  {:<10} {:<10} (fetched {})",
                c.editor, c.version, c.fetched_at
            );
        }
    }
}

/// The spec tiers `status` reports: the same tiered load a scan performs,
/// from local files only, so the versions shown are the ones a scan judges
/// with. Opened with [`CacheStore::existing`], so a status on a machine that
/// never synced leaves no cache directory behind.
fn status_tiers(
    cache_dir: &std::path::Path,
    keyset: &Keyset,
    tiers: TierFilter,
) -> rvl_cache::TieredLoaded {
    rvl_cache::load_tiered(
        &CacheStore::existing(cache_dir),
        &CacheStore::existing(&cache_dir.join(rvl_cache::OSS_DIR)),
        keyset,
        &rvl_cache::today_utc(),
        tiers,
    )
}

/// The "Specs:" section of `status`: one line per tier, each followed by
/// its staleness note when it has one. A tier the filter does not load says
/// why and nothing else, so no version or hash of it reaches the output.
fn render_status_specs(loaded: &rvl_cache::TieredLoaded, tiers: TierFilter) -> String {
    use rvl_cache::Tier;
    use std::fmt::Write as _;
    let mut out = String::from("\nSpecs:\n");
    for (tier, label, slot) in [
        (Tier::Oss, "oss tier", &loaded.oss),
        (Tier::Commercial, "spec cache", &loaded.commercial),
    ] {
        if tier == Tier::Commercial {
            if let Some(why) = commercial_skip_reason(tiers) {
                let _ = writeln!(out, "  {label}: not loaded ({why})");
                continue;
            }
        }
        match slot {
            Some(l) => {
                let _ = writeln!(out, "  {}", l.summary_line(tier));
                if let Some(note) = l.staleness_line(tier) {
                    let _ = writeln!(out, "  {note}");
                }
            }
            None => {
                let _ = writeln!(out, "  {label}: not installed (run '{BIN} sync')");
            }
        }
    }
    out
}

/// The "Plugins:" section `status` prints (item 1), from the
/// same drift report `skills status` renders.
///
/// Deliberately rvl-cli's `status` shape, not `skills status`'s: one
/// `<harness>: v<version> (state)` line per install, the "run install"
/// hint when there are none, and the per-harness upgrade command when a
/// newer version is served. rvl-cli's `status` reads only its own
/// `plugins.json`; this also lists the v1 records the v2 store has not
/// adopted yet, so a mid-cutover user sees every install they have.
fn render_status_plugins(report: &rvl_skills::flow::StatusReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::from("\nPlugins:\n");
    if report.harnesses.is_empty() && report.v1_installs.is_empty() {
        out.push_str("  No plugins installed\n");
        let _ = writeln!(out, "  Run '{BIN} plugin install <agent>' to install");
        let available: Vec<&str> = rvl_skills::harness::registry()
            .iter()
            .map(|h| h.editor_param())
            .collect();
        let _ = writeln!(out, "  Available: {}", available.join(", "));
        return out;
    }
    for h in &report.harnesses {
        match &h.update_available {
            Some(v) => {
                let _ = writeln!(
                    out,
                    "  {}: v{} (update available: v{v})",
                    h.harness, h.installed_version
                );
                let _ = writeln!(
                    out,
                    "    Run '{BIN} plugin update {}' to upgrade",
                    h.harness
                );
            }
            None if report.served_version.is_some() => {
                let _ = writeln!(
                    out,
                    "  {}: v{} (up to date)",
                    h.harness, h.installed_version
                );
            }
            None => {
                let _ = writeln!(out, "  {}: v{}", h.harness, h.installed_version);
            }
        }
    }
    for p in &report.v1_installs {
        let _ = writeln!(
            out,
            "  {}: v{} (installed by rvl-cli)",
            p.harness, p.version
        );
        let _ = writeln!(out, "    Run '{BIN} plugin update {}' to adopt", p.harness);
    }
    out
}

/// Everything the `skills` and `plugin` surfaces need, resolved once: home,
/// the skills cache store, the HTTP fetcher, and the policy env switches.
/// Uses the same base URL/org key resolution as `sync` (rvl env >
/// rvl-cli env > shared config file) and the spec cache's offline kill
/// switch.
struct SkillsCtx {
    home: PathBuf,
    store: rvl_skills::store::SkillsStore,
    fetcher: rvl_skills::fetch::HttpFetcher,
    trust: rvl_skills::trust::TrustStore,
    trust_key: Option<String>,
    offline: bool,
    has_key: bool,
    allow_unsigned: bool,
    allow_missing_checksum: bool,
}

impl SkillsCtx {
    fn resolve(cfg: &Config) -> anyhow::Result<Self> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("HOME is not set; cannot locate harness directories"))?;
        let skills_cache_dir = std::env::var_os("RVL_SKILLS_CACHE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".revelara").join("cache").join("skills"));
        let store = rvl_skills::store::SkillsStore::open(&skills_cache_dir)?;
        let fetcher = rvl_skills::fetch::HttpFetcher {
            base_url: cfg.base_url.clone(),
            org_key: cfg.org_key.clone(),
        };
        // Beside config.yaml and never inside it: the shared-config contract
        // keeps key material out of the config file.
        let trust =
            rvl_skills::trust::TrustStore::at(&home.join(".revelara").join("trusted_keys.json"));
        Ok(Self {
            home,
            store,
            fetcher,
            trust,
            trust_key: std::env::var(rvl_skills::trust::TRUST_ENV)
                .ok()
                .filter(|v| !v.trim().is_empty()),
            offline: cfg.offline,
            has_key: !cfg.org_key.is_empty(),
            allow_unsigned: std::env::var("RVL_ALLOW_UNSIGNED_PLUGIN").ok().as_deref() == Some("1"),
            allow_missing_checksum: std::env::var("RVL_ALLOW_MISSING_CHECKSUM").ok().as_deref()
                == Some("1"),
        })
    }

    fn env(&self) -> rvl_skills::flow::Env<'_> {
        rvl_skills::flow::Env {
            store: &self.store,
            fetcher: &self.fetcher,
            trust: &self.trust,
            server: &self.fetcher.base_url,
            trust_key: self.trust_key.clone(),
            home: &self.home,
            cache_scope: self.fetcher.cache_scope(),
            offline: self.offline,
            allow_unsigned: self.allow_unsigned,
            allow_missing_checksum: self.allow_missing_checksum,
        }
    }

    fn require_key(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.offline || self.has_key,
            "no API key found: set RVL_API_KEY, or add \
             `api_key` to ~/.revelara/config.yaml (or set RVL_OFFLINE=1 \
             to install from the local cache)"
        );
        Ok(())
    }
}

/// `rvl skills`: resolve env/config once, then dispatch.
fn run_skills(cfg: &Config, cmd: SkillsCmd) -> anyhow::Result<ExitCode> {
    let ctx = SkillsCtx::resolve(cfg)?;
    let env = ctx.env();
    match cmd {
        SkillsCmd::Install {
            harness,
            no_register,
        } => {
            ctx.require_key()?;
            let (_, failed) = run_skills_install(&env, harness, no_register, false)?;
            Ok(skills_exit(failed))
        }
        SkillsCmd::Update {
            harness,
            no_register,
        } => {
            ctx.require_key()?;
            let (_, failed) = run_skills_install(&env, harness, no_register, true)?;
            Ok(skills_exit(failed))
        }
        SkillsCmd::Status => {
            render_skills_status(&rvl_skills::flow::status(&env));
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// `rvl plugin`: the rvl-cli parity command surface over the same
/// machinery. Install/update delegate to [`run_skills_install`]; list
/// renders the same drift report `skills status` uses; remove, editors, and
/// agents call the corresponding machinery capabilities.
fn run_plugin(cfg: &Config, cmd: PluginCmd) -> anyhow::Result<ExitCode> {
    let ctx = SkillsCtx::resolve(cfg)?;
    let env = ctx.env();
    match cmd {
        PluginCmd::Install {
            harness,
            no_register,
            project,
            all,
            no_context_files,
        } => {
            let harness = resolve_all_alias(harness, all)?;
            ctx.require_key()?;
            if project {
                let root = detect_project_root()?;
                let installed = run_plugin_install_project(&env, harness, &root)?;
                write_context_files(&root, &installed.0, no_context_files);
                return Ok(skills_exit(installed.1));
            }
            let (installed, failed) = run_skills_install(&env, harness, no_register, false)?;
            write_context_files(Path::new("."), &installed, no_context_files);
            Ok(skills_exit(failed))
        }
        PluginCmd::Update {
            harness,
            no_register,
            all,
            no_context_files,
        } => {
            let harness = resolve_all_alias(harness, all)?;
            ctx.require_key()?;
            let (installed, failed) = run_skills_install(&env, harness, no_register, true)?;
            write_context_files(Path::new("."), &installed, no_context_files);
            Ok(skills_exit(failed))
        }
        PluginCmd::List => {
            render_skills_status(&rvl_skills::flow::status(&env));
            render_project_installs();
            Ok(ExitCode::SUCCESS)
        }
        PluginCmd::Remove {
            harness,
            yes,
            project,
        } => run_plugin_remove(&env, &harness, yes, project),
        PluginCmd::Editors => {
            run_plugin_editors(&env);
            Ok(ExitCode::SUCCESS)
        }
        PluginCmd::Agents {
            editor,
            json,
            format,
        } => run_plugin_agents(&env, &editor, json, format.as_deref()),
    }
}

/// The repository a `--project` install/remove targets: the git root when
/// there is one, else the current directory (rvl-cli `detectProjectRoot`).
fn detect_project_root() -> anyhow::Result<PathBuf> {
    let cwd = std::env::current_dir()?;
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(&cwd)
        .args(["rev-parse", "--show-toplevel"])
        .output();
    if let Ok(out) = out {
        if out.status.success() {
            let root = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !root.is_empty() {
                return Ok(PathBuf::from(root));
            }
        }
    }
    Ok(cwd)
}

/// `plugin install --project`: write the skills into THIS repository so they
/// can be committed. With no harness named, every detected harness that has
/// a project-local layout gets one (the rest are reported as skipped, never
/// silently dropped). Returns the installed harness names and failure count.
fn run_plugin_install_project(
    env: &rvl_skills::flow::Env,
    harness: Option<String>,
    project_root: &Path,
) -> anyhow::Result<(Vec<String>, usize)> {
    let targets: Vec<String> = match harness {
        Some(name) => {
            anyhow::ensure!(
                rvl_skills::harness::by_name(&name).is_some(),
                "unsupported harness: {name} (supported: {})",
                rvl_skills::harness::supported_names().join(", ")
            );
            vec![name]
        }
        None => {
            let detect_env = rvl_skills::harness::DetectEnv::new(env.home);
            let detected = rvl_skills::harness::detect_installed(&detect_env);
            if detected.is_empty() {
                println!(
                    "No supported coding-agent harness detected (supported: {}).",
                    rvl_skills::harness::supported_names().join(", ")
                );
                print_near_misses(&detect_env);
                return Ok((Vec::new(), 0));
            }
            println!(
                "Detected {} coding-agent harness(es): {}",
                detected.len(),
                detected.join(", ")
            );
            print_near_misses(&detect_env);
            println!();
            detected
        }
    };

    let mut installed: Vec<String> = Vec::new();
    let mut failed = 0usize;
    for name in &targets {
        let Some(h) = rvl_skills::harness::by_name(name) else {
            continue;
        };
        if h.local_dir().is_none() {
            // Named explicitly, this is an error the caller must see; in a
            // detected sweep it is just not applicable.
            if targets.len() == 1 {
                anyhow::bail!(
                    "--project is not supported for {name}: its install is user-level, \
                     not project-local. Run '{BIN} plugin install {name}' without --project."
                );
            }
            println!("skipping {name} (no project-local layout)");
            continue;
        }
        match rvl_skills::flow::install_one_project(env, h.as_ref(), project_root) {
            Ok(report) => {
                render_install_report(env.home, &report, true);
                installed.push(name.clone());
            }
            Err(e) => {
                eprintln!("{name}: {e}");
                failed += 1;
            }
        }
    }
    Ok((installed, failed))
}

/// Resolve rvl-cli's `--all` spelling. This binary already
/// means "every harness" by OMITTING the name, so `--all` is that default
/// under rvl-cli's name. Combining it with a harness name is contradictory
/// and is refused rather than silently resolved one way.
fn resolve_all_alias(harness: Option<String>, all: bool) -> anyhow::Result<Option<String>> {
    if all {
        if let Some(name) = harness {
            anyhow::bail!(
                "--all installs into every harness, so it cannot be combined with \
                 '{name}'. Drop one: '{BIN} plugin install' (all) or \
                 '{BIN} plugin install {name}' (just that one)."
            );
        }
        return Ok(None);
    }
    Ok(harness)
}

/// The post-install context-file step, mirroring rvl-cli's split: AGENTS.md
/// is written for EVERY harness (rvl-cli `installContextFiles`, called
/// centrally by `InstallPluginWithOptions`), and CLAUDE.md additionally when
/// the Claude harness was one of them (rvl-cli's Claude custom installer).
///
/// `git_root` detection and the "not a git repo" notice live in
/// [`context_files::install_context_files`]; CLAUDE.md piggybacks on the same
/// detection so the two files can never disagree about which repo they're in.
fn write_context_files(start_dir: &Path, installed: &[String], skip: bool) {
    if skip {
        println!("Skipping AGENTS.md/CLAUDE.md context files (--no-context-files)");
        return;
    }
    context_files::install_context_files(start_dir, false, &mut std::io::stdout());
    if !installed.iter().any(|h| h == "claude") {
        return;
    }
    let Ok(git_root) = hook::git_toplevel(start_dir) else {
        return;
    };
    match context_files::ensure_claude_md(&git_root, true) {
        Err(e) => eprintln!("Warning: could not set up CLAUDE.md: {e}"),
        Ok(context_files::Action::Skipped) => {}
        Ok(action) => println!("✓ CLAUDE.md: {}", action.as_str()),
    }
}

/// The "Project-local installations" section of `plugin list`: the skills a
/// repository carries itself, which live outside the install store because
/// the repo IS the record.
fn render_project_installs() {
    let Ok(root) = detect_project_root() else {
        return;
    };
    let installs = rvl_skills::flow::project_installs(&root);
    if installs.is_empty() {
        return;
    }
    println!("\nProject-local installations ({}):", root.display());
    for p in installs {
        // Several harnesses share `.agents/skills`; one line per directory
        // names them all instead of repeating the same path seven times.
        println!("  {}  ({})", p.dir.display(), p.harnesses.join(", "));
    }
}

/// One-line y/N confirmation on stdin (mirrors `rvl plugin remove`).
fn confirm(prompt: &str) -> bool {
    use std::io::Write as _;
    print!("{prompt} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// `plugin remove <harness>`: confirm, remove via the machinery, then run
/// any unregistration commands best-effort.
fn run_plugin_remove(
    env: &rvl_skills::flow::Env,
    harness: &str,
    yes: bool,
    project: bool,
) -> anyhow::Result<ExitCode> {
    let Some(h) = rvl_skills::harness::by_name(harness) else {
        anyhow::bail!(
            "unsupported harness: {harness} (supported: {})",
            rvl_skills::harness::supported_names().join(", ")
        );
    };
    let scope = if project { "project-local" } else { "global" };
    // Resolve the project directory BEFORE prompting, so a harness that
    // cannot be removed project-locally says so instead of asking first.
    let project_root = if project {
        let root = detect_project_root()?;
        rvl_skills::flow::project_dir(h.as_ref(), &root)?;
        Some(root)
    } else {
        None
    };
    if !yes && !confirm(&format!("Remove {scope} Revelara skills for {harness}?")) {
        println!("Cancelled.");
        return Ok(ExitCode::SUCCESS);
    }
    let report = match &project_root {
        Some(root) => rvl_skills::flow::remove_one_project(env, h.as_ref(), root)?,
        None => rvl_skills::flow::remove_one(env, h.as_ref())?,
    };
    match report.receipt.files_removed {
        Some(n) => println!(
            "removed {harness}: {n} file(s) under {}",
            report.receipt.location.display()
        ),
        None => println!("removed {harness}: {}", report.receipt.location.display()),
    }
    if let Some(reg) = report.receipt.register.as_ref().filter(|_| !project) {
        if binary_on_path(reg.binary) {
            run_removal_registration(reg);
        } else {
            println!(
                "'{}' not found on PATH; to unregister once it is:",
                reg.binary
            );
            print_registration_commands(reg);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Run post-removal unregistration commands. ALL steps are best-effort: a
/// plugin that was never registered must not fail its removal.
fn run_removal_registration(reg: &rvl_skills::harness::Registration) {
    for argv in &reg.commands {
        let ok = std::process::Command::new(reg.binary)
            .args(argv)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            eprintln!(
                "note: '{} {}' failed (already unregistered?)",
                reg.binary,
                argv.join(" ")
            );
        }
    }
}

/// `plugin editors`: the server-side editor list, degrading to the built-in
/// harness registry when the Revelara API is unreachable or offline.
fn run_plugin_editors(env: &rvl_skills::flow::Env) {
    match rvl_skills::flow::editors(env) {
        Ok(editors) => {
            println!("Supported editors (served by the Revelara API):");
            for e in editors {
                println!("  {:<14} {} (tier {})", e.name, e.display_name, e.tier);
            }
        }
        Err(err) => {
            eprintln!("warning: {err}; showing the built-in harness list");
            println!("Supported harnesses (built-in):");
            for h in rvl_skills::harness::registry() {
                println!("  {:<14} {}", h.name(), h.display_name());
            }
        }
    }
    println!("\nInstall:  {BIN} plugin install <name>");
}

/// `plugin agents`: list installed lenses from disk (never the network).
/// The `--json` OUTPUT CONTRACT — {"agents":[{"id":"...","description":
/// "..."}]} — is what the scan skill parses as the source of truth for
/// available lenses, so on any resolution error JSON mode still emits the
/// empty contract shape (warning on stderr) and exits 0; the parser must
/// never see non-JSON on stdout.
fn run_plugin_agents(
    env: &rvl_skills::flow::Env,
    editor: &str,
    json: bool,
    format: Option<&str>,
) -> anyhow::Result<ExitCode> {
    let as_json = match format {
        Some("json") => true,
        // --json stays honored alongside an explicit table format,
        // mirroring rvl-cli's alias semantics.
        Some("table") | Some("text") | Some("") | None => json,
        Some(other) => anyhow::bail!("invalid --format {other:?} (valid: table, json)"),
    };
    // rvl's own record wins; a v1 rvl-cli record is the fallback so an
    // upgraded user's lens listing keeps working on day one.
    let agents = rvl_skills::agents::installed_agents_dir(env.store, env.home, editor)
        .and_then(|(dir, source)| Ok((rvl_skills::agents::list_agents(&dir)?, source)));
    match agents {
        Ok((agents, source)) => {
            if as_json {
                // The contract is IDENTICAL regardless of which record
                // resolved the directory.
                println!(
                    "{}",
                    serde_json::to_string(&rvl_skills::agents::AgentsOutput { agents })?
                );
            } else {
                if source == rvl_skills::agents::RecordSource::V1 {
                    eprintln!(
                        "note: {editor} skills were installed by rvl-cli; run \
                         '{BIN} plugin update {editor}' to adopt them into {BIN}"
                    );
                }
                for a in agents {
                    if a.description.is_empty() {
                        println!("{}", a.id);
                    } else {
                        println!("{}\t{}", a.id, a.description);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(e) if as_json => {
            println!(
                "{}",
                serde_json::to_string(&rvl_skills::agents::AgentsOutput { agents: Vec::new() })?
            );
            eprintln!("warning: {e}");
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("error: {e}");
            Ok(ExitCode::FAILURE)
        }
    }
}

/// The positional SUBCOMMAND of `scan` that arms the one-shot force-through
/// marker. It occupies the same slot as the scan path, which is
/// why it must be recognized before anything treats that slot as a directory.
const FORCE_NEXT: &str = "force-next";

/// Everything that must be decided before the spec cache is opened, for a
/// deterministic scan. Returns `Some(exit)` when the scan must
/// not run.
///
/// 1. The target must exist and be a directory. Before this, `rvl scan
///    <path-that-does-not-exist>` walked an empty tree, found nothing, and
///    printed "0 advisory - commit clean" with exit 0 — a gate that reports
///    success for an input it never read. That is the root enabler behind
///    `scan force-next` silently passing, and it would have come back under
///    some other name. The message and the exit code are rvl-cli's, from the
///    equivalent check on its own gate entrypoint (`scan --agent`, which exits
///    `ExitUsage` for a target that does not stat as a directory).
///
/// 2. An armed force-through skips the scan ENTIRELY and exits 0, after
///    announcing itself, writing the audit record, and consuming the marker.
///    Skipping outright is the point: the bypass exists for shipping a lesser
///    risk to fix a greater one, so it must not pay the scan's wall clock.
fn scan_preflight(path: Option<&Path>, retrieved: Option<&Path>) -> Option<ExitCode> {
    let target = path.map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    // `--retrieved` is a prebuilt packet stream; the path is documented as
    // ignored in that mode, so it is not validated here either.
    if retrieved.is_none() {
        let abs = std::path::absolute(&target).unwrap_or_else(|_| target.clone());
        if !abs.is_dir() {
            eprintln!("Error: target is not a directory: {}", abs.display());
            return Some(ExitCode::from(2));
        }
    }
    let root = force::git_toplevel(&target).unwrap_or(target);
    let mechanism = force::force_state(&root)?;
    force::handle_force_through(&root, mechanism);
    Some(ExitCode::SUCCESS)
}

/// Does this `scan` invocation select SUBMISSION mode?
///
/// The single definition of the rule, so the dispatch guard and the
/// stray-flag check below cannot drift apart: the day one grows a sixth
/// selector and the other does not, a flag becomes silently ignored again,
/// which is exactly the bug an earlier change exists to close.
fn selects_submission(
    stdin: bool,
    file: Option<&Path>,
    scan_dir: Option<&Path>,
    service: Option<&str>,
    dry_run: bool,
) -> bool {
    stdin || file.is_some() || scan_dir.is_some() || service.is_some() || dry_run
}

/// The flags that select submission mode, as prose for the usage error. A
/// reader who typed `--team` needs the RULE, not just the refusal.
const SUBMISSION_SELECTORS: &str = "--stdin, --file, --scan-dir, --service, or --dry-run";

/// Submission-only flags the caller EXPLICITLY typed on a deterministic scan.
///
/// Before this, `rvl scan --team=backend-team` ran an ordinary local scan and
/// dropped the team on the floor: no error, no warning, nothing submitted. A
/// silent no-op is the worst failure shape available here, because the user
/// believes the flag took effect — and `--format=json` made it worse than
/// cosmetic, since a script asking for JSON silently received the human
/// ladder.
///
/// Every flag below is `Option`/`bool` with NO clap default, so `Some(_)` /
/// `true` proves the user typed it. Nothing here can be tripped by a default
/// value, which is the property that lets this be a hard error rather than a
/// warning.
/// The submission-only flags as clap parsed them, borrowed from the
/// `Cmd::Scan` arm. A struct rather than eight positional parameters so a
/// new flag cannot silently take the wrong slot at a call site.
#[derive(Default)]
struct SubmissionFlags<'a> {
    team: Option<&'a str>,
    target: Option<&'a Path>,
    cleanup_on_success: bool,
    timeout: Option<&'a str>,
    format: Option<&'a str>,
    ci: bool,
    review: bool,
    cs_file: Option<&'a Path>,
}

fn stray_submission_flags(f: &SubmissionFlags) -> Vec<&'static str> {
    let mut out = Vec::new();
    if f.team.is_some() {
        out.push("--team");
    }
    if f.target.is_some() {
        out.push("--target");
    }
    if f.cleanup_on_success {
        out.push("--cleanup-on-success");
    }
    if f.timeout.is_some() {
        out.push("--timeout");
    }
    if f.format.is_some() {
        out.push("--format");
    }
    // `--ci` is `--format json` under another name, so it is stray for the
    // same reason `--format` is, and is named by the flag the user typed.
    // `--auto-infer` is NOT here: it selects the mode submission already
    // uses, so nothing is dropped by ignoring it anywhere.
    if f.ci {
        out.push("--ci");
    }
    // `--review` and `--cs-file` DO drop something on a local scan: the
    // requested `scan_mode` and an entire control structure. Same rule as
    // `--ci`, opposite of `--auto-infer`.
    if f.review {
        out.push("--review");
    }
    if f.cs_file.is_some() {
        out.push("--cs-file");
    }
    out
}

/// The usage error for [`stray_submission_flags`]: names every offending flag
/// and what it requires, then shows the invocation that would honor it.
fn stray_submission_flag_error(flags: &[&str]) -> String {
    let (subject, verb) = if flags.len() == 1 {
        (format!("{} is a submission-mode flag", flags[0]), "has")
    } else {
        (
            format!("{} are submission-mode flags", flags.join(", ")),
            "have",
        )
    };
    format!(
        "{subject} and {verb} no effect on a deterministic scan, so it would have been \
         silently dropped. Submission mode is selected by {SUBMISSION_SELECTORS} — e.g. \
         `{BIN} scan --service <name> --scan-dir <dir>{example}`. For a local scan, drop \
         the flag.",
        BIN = rvl_data::BIN,
        example = flags
            .iter()
            .map(|f| format!(
                " {f}{}",
                // Boolean flags take no value; showing "<value>" after one
                // hands the reader a command that fails differently.
                if matches!(*f, "--cleanup-on-success" | "--ci" | "--review") {
                    ""
                } else {
                    " <value>"
                }
            ))
            .collect::<String>(),
    )
}

fn run() -> anyhow::Result<ExitCode> {
    // EMPTY FLAG VALUES: argv is handed to clap UNTOUCHED.
    // an earlier change stripped `--x=` tokens here so they would read as absent,
    // but argv only knows a token's shape: the strip also swallowed the
    // usage errors a numeric flag owes on `--limit=`, the exit-2 a MISSPELLED
    // flag owes whatever its spelling, and the empty values that rvl-cli
    // deliberately puts on the wire (`risk resolve --reason=`). Empty means
    // whatever the CONSUMER says it means, exactly as in rvl-cli — see
    // `empty_flag::SEMANTICS` for the per-flag audit, and
    // `empty_flag::normalize` for this binary's own commands.
    let mut cli = Cli::parse_from(std::env::args());
    if let Some(name) = cli.context.take() {
        rvl_data::config::set_context_flag(name);
    }
    if let Some(cmd) = cli.cmd.as_mut() {
        empty_flag::normalize(cmd);
    }
    let Some(cmd) = cli.cmd else {
        // Bootstrap behavior preserved: bare invocation prints help, exits 0.
        use clap::CommandFactory;
        Cli::command().print_help()?;
        return Ok(ExitCode::SUCCESS);
    };
    // rvl-cli data-command port: these manage their own
    // config/exit-code contract inside rvl-data (rvl-cli parity) and never
    // touch the spec cache, so they dispatch before the store opens.
    let cmd = match cmd {
        // `scan digest` / `scan finalize`: file transforms, so they dispatch
        // before submission mode and before the spec store opens.
        Cmd::Scan {
            tool: Some(tool), ..
        } => return run_scan_tool(tool),
        // `scan force-next` is a positional SUBCOMMAND, not a path.
        // Intercepted first, exactly as rvl-cli intercepts it
        // before flag parsing: otherwise it parses as a directory to scan and
        // the documented emergency bypass reports "commit clean", exit 0,
        // having bypassed nothing.
        Cmd::Scan {
            ref path,
            ref target,
            ..
        } if path.as_deref().map(Path::as_os_str) == Some(FORCE_NEXT.as_ref()) => {
            return Ok(force::run_force_next(target.as_deref()));
        }
        // Scan SUBMISSION mode: `--scan-dir`/`--file`/
        // `--stdin` (or a lone `--service`, which rvl-cli answers with its
        // "must specify an input" error) routes to the ported rvl-cli
        // submit surface. Dispatches before the store opens: submission
        // needs API credentials, never the spec cache.
        Cmd::Scan {
            service,
            team,
            target,
            stdin,
            file,
            scan_dir,
            cleanup_on_success,
            dry_run,
            timeout,
            format,
            ci,
            auto_infer,
            review,
            cs_file,
            ..
        } if selects_submission(
            stdin,
            file.as_deref(),
            scan_dir.as_deref(),
            service.as_deref(),
            dry_run,
        ) =>
        {
            // rvl-cli `--ci` == this binary's `--format json` (both land on
            // `scan_mode: "ci"`). An explicit `--format` is never overridden.
            let format = match (format, ci) {
                (None, true) => Some("json".to_string()),
                (f, _) => f,
            };
            return Ok(rvl_data::scan_submit::run(
                rvl_data::scan_submit::SubmitArgs {
                    service,
                    team,
                    target,
                    stdin,
                    file,
                    scan_dir,
                    cleanup_on_success,
                    dry_run,
                    timeout,
                    format,
                    // rvl-cli resolves `--ci > --auto-infer > --review`.
                    // `--ci` is folded into `--format json` above;
                    // `--auto-infer` selects the default mode, so it wins
                    // over `--review` by cancelling it here rather than by
                    // an extra branch in the mode match.
                    review: review && !auto_infer,
                    cs_file,
                },
                env!("CARGO_PKG_VERSION"),
            ));
        }
        // Deterministic scan carrying a SUBMISSION-ONLY flag.
        // Reaching this arm means the guard above already decided this is not
        // a submission, so every flag `stray_submission_flags` finds is one
        // the rest of this command would ignore. Refusing costs the user one
        // corrected command; accepting costs them a scan they believe was
        // submitted, or a script that asked for JSON and parsed a ladder.
        //
        // Placed BEFORE the store opens on purpose: a mistyped flag is a
        // usage error whether or not this machine has a verifiable spec
        // cache, and it must not be masked by exit 1 from the cache load.
        Cmd::Scan {
            ref team,
            ref target,
            cleanup_on_success,
            ref timeout,
            ref format,
            ci,
            review,
            ref cs_file,
            ..
        } if !stray_submission_flags(&SubmissionFlags {
            team: team.as_deref(),
            target: target.as_deref(),
            cleanup_on_success,
            timeout: timeout.as_deref(),
            format: format.as_deref(),
            ci,
            review,
            cs_file: cs_file.as_deref(),
        })
        .is_empty() =>
        {
            let stray = stray_submission_flags(&SubmissionFlags {
                team: team.as_deref(),
                target: target.as_deref(),
                cleanup_on_success,
                timeout: timeout.as_deref(),
                format: format.as_deref(),
                ci,
                review,
                cs_file: cs_file.as_deref(),
            });
            let f = rvl_data::Failure::usage(stray_submission_flag_error(&stray));
            eprintln!("error: {}", f.msg);
            return Ok(ExitCode::from(f.code));
        }
        // Onboarding surface: init needs the skills machinery
        // for its plugin step and syncs the spec cache itself,
        // so it opens no store here; hook is pure file operations on
        // .git/hooks. Both dispatch before the store opens.
        Cmd::Init {
            project,
            skip_plugin,
            force,
            yes,
            no_context_files,
        } => {
            let cfg = Config::from_env()?;
            return Ok(init::run(
                init::InitArgs {
                    project,
                    skip_plugin,
                    force,
                    yes,
                    no_context_files,
                },
                || {
                    let ctx = SkillsCtx::resolve(&cfg)?;
                    ctx.require_key()?;
                    let (installed, _failed) = run_skills_install(&ctx.env(), None, false, false)?;
                    // rvl-cli marks the plugin installed when ANY editor
                    // ended up with skills; per-harness failures were
                    // already reported by the machinery.
                    Ok(!installed.is_empty())
                },
                || autosync::init_sync(&cfg),
            ));
        }
        Cmd::Hook { cmd } => return Ok(hook::run(cmd)),
        // Same bytes clap's `--version` prints, so the two spellings can
        // never drift apart.
        Cmd::Version => {
            println!("{BIN} {}", env!("CARGO_PKG_VERSION"));
            return Ok(ExitCode::SUCCESS);
        }
        // Environment diagnosis. Dispatches before the store
        // opens because a MISSING spec cache is one of the things it reports:
        // opening the store here would turn that report into exit 1 from the
        // cache loader, which is the failure the command exists to explain.
        Cmd::Doctor { path, fix, format } => {
            return Ok(doctor::run(doctor::DoctorArgs { path, fix, format }))
        }
        // Catalog alignment report: dispatches before the
        // store opens for the same reason doctor does - it must run in a
        // repo whose local setup is incomplete.
        Cmd::Service {
            cmd: ServiceCmd::Check { fix },
        } => return Ok(service_check::run(service_check::CheckArgs { fix })),
        Cmd::Login => return Ok(rvl_data::auth::run_login()),
        Cmd::Logout => return Ok(rvl_data::auth::run_logout()),
        // The plugin section is a closure so it runs only AFTER the
        // credential check passes: it makes its own server call, and
        // rvl-cli does not reach out for it on a failed connection either.
        // The specs section reads only local files, so it is rendered up
        // front and printed on every path.
        Cmd::Status => {
            let cfg = Config::from_env()?;
            let tiers = tier_filter(false, &cfg.org_key);
            let specs = render_status_specs(
                &status_tiers(&cfg.cache_dir, &keyset::trusted_keyset()?, tiers),
                tiers,
            );
            return Ok(rvl_data::auth::run_status(
                env!("CARGO_PKG_VERSION"),
                &specs,
                || {
                    let ctx = SkillsCtx::resolve(&cfg).ok()?;
                    Some(render_status_plugins(&rvl_skills::flow::status(&ctx.env())))
                },
            ));
        }
        Cmd::Risk { cmd } => return Ok(rvl_data::risk::run(cmd)),
        Cmd::Control { cmd } => return Ok(rvl_data::control::run(cmd)),
        Cmd::Factor { cmd } => return Ok(rvl_data::factor::run(cmd)),
        Cmd::Compliance { cmd } => return Ok(rvl_data::compliance::run(cmd)),
        Cmd::Knowledge { cmd } => return Ok(rvl_data::knowledge::run(cmd)),
        Cmd::Incident { cmd } => return Ok(rvl_data::incident::run(cmd)),
        Cmd::Evidence { cmd } => return Ok(rvl_data::evidence::run(cmd)),
        Cmd::Feedback { args } => {
            return Ok(rvl_data::feedback::run(
                args,
                "feedback",
                env!("CARGO_PKG_VERSION"),
            ))
        }
        Cmd::Bugreport { args } => {
            return Ok(rvl_data::feedback::run(
                args,
                "bug",
                env!("CARGO_PKG_VERSION"),
            ))
        }
        Cmd::Config { cmd } => return Ok(rvl_data::config::run(cmd)),
        Cmd::Stpa { cmd } => return Ok(rvl_data::stpa::run(cmd)),
        Cmd::Completion { shell } => {
            use clap::CommandFactory as _;
            let mut command = Cli::command();
            clap_complete::generate(
                clap_complete::Shell::from(shell),
                &mut command,
                "rvl",
                &mut std::io::stdout(),
            );
            return Ok(ExitCode::SUCCESS);
        }
        other => other,
    };
    // Deterministic-scan pre-flight, BEFORE the store opens, for
    // the same reason the stray-flag arm above is: neither answer depends on
    // this machine having a verifiable spec cache, and neither may be masked by
    // exit 1 from the cache load. A force-through in particular must survive a
    // broken cache — it is the emergency path.
    if let Cmd::Scan {
        path, retrieved, ..
    } = &cmd
    {
        if let Some(code) = scan_preflight(path.as_deref(), retrieved.as_deref()) {
            return Ok(code);
        }
    }
    let cfg = Config::from_env()?;
    let store = CacheStore::open(&cfg.cache_dir)?;
    let keyset = keyset::trusted_keyset()?;
    let state_path = last_scan_path(&cfg.cache_dir);
    match cmd {
        Cmd::Scan {
            path,
            retrieved,
            specs_file,
            judgments,
            oss_only,
            out,
            color,
            incremental,
            strict,
            scan_budget,
            helper_timeout,
            include_tests,
            changed_only,
            base,
            agent,
            blend,
            staged,
            pre_push,
            mode,
            hook,
            spec_version,
            verbose,
            ..
        } => {
            autosync::set_pin(autosync::resolve_pin(spec_version));
            let path = path.unwrap_or_else(|| PathBuf::from("."));
            let tiers = tier_filter(oss_only, &cfg.org_key);
            // The base-ref chain, resolved once and used twice:
            // to pick the changed-set question below, and HERE to decide what
            // a v1 `--changed-only` meant. v1 resolved that flag against this
            // same chain, so with a base ref in play the alias must too —
            // an earlier change could only map it to `--hook pre-push` because the
            // chain did not exist yet.
            let base_chain = base_ref::chain(base.as_deref(), &path);
            // rvl-cli v1 hook shims run THIS binary after a `brew upgrade`
            // (the cask keeps the name `rvl`), so their flags must resolve
            // here or `git commit` fails and no commit is created.
            // See `compat` for the mapping and its rationale.
            let compat::Scoping {
                incremental,
                changed_only,
                hook,
                notice,
                never_block,
            } = compat::resolve(
                compat::V1Flags {
                    agent,
                    staged,
                    pre_push,
                    mode: mode.as_deref(),
                },
                incremental,
                changed_only,
                hook.as_deref(),
                base_chain.is_configured(),
            )?;
            compat::set_never_block(never_block);
            // The clock starts here, before any lane runs, and after the v1
            // aliases resolve: `--staged` is a pre-commit scan and gets that
            // hook's budget. A replayed stream runs no helper, so it has
            // nothing to bound.
            let limits = if retrieved.is_some() {
                budget::Limits::none()
            } else {
                budget::Limits::resolve(&path, hook.as_deref(), scan_budget, helper_timeout)
            };
            // `--blend` is a manual scan. On the hook path the consented lane
            // owns agent use, and a v1 shim must never grow an
            // agent call it did not ask for; refuse rather than pick one.
            anyhow::ensure!(
                !(blend && hook.is_some()),
                "--blend is for manual scans and cannot run on the hook path \
                 (--hook, --staged, --pre-push); hooks use the consented agent lane \
                 (scanner.use_agent + scanner.agent_hooks in .revelara.yaml)"
            );
            match notice {
                // The v1 notice already names `--agent` and says exactly what
                // ran instead, so the generic alias paragraph would only add
                // noise to every commit in a not-yet-repaired repo.
                Some(n) => eprint!("{n}"),
                None if agent => agent_alias_notice(),
                None => {}
            }
            // Only the incremental path implements change scoping. Refuse
            // rather than silently scanning the whole repo while the caller
            // believes it is scoped -- a gate that lies about its scope is
            // worse than no gate. (The changed set itself comes
            // from git, not from the incremental pass -- an earlier change.)
            anyhow::ensure!(
                !changed_only || (incremental && retrieved.is_none()),
                "--changed-only requires --incremental (and is incompatible with --retrieved): \
                 change scoping is implemented on the incremental path only, so there is \
                 nothing to scope to without it"
            );
            // The packet index caches what a helper returned, and it is built
            // with the test-path skip in place. Honoring the flag on
            // a warm scan would lift the skip for the re-parsed files only and
            // report that partial answer as the repo's, so refuse rather than
            // mislead, the same shape as the --changed-only guard above.
            anyhow::ensure!(
                !include_tests || !(incremental && retrieved.is_none()),
                "--include-tests applies to a full scan only: the incremental packet index is \
                 built with test paths skipped, so a warm scan cannot honor it for the whole \
                 repository. Re-run without --incremental to scan test code."
            );
            // After every flag check, so a usage error fetches nothing.
            if specs_file.is_none() {
                autosync::first_sync(&cfg, &store, &keyset, tiers)?;
            }
            // `--incremental` only applies when we own retrieval; `--retrieved`
            // is a prebuilt stream with no per-file hash gate to reuse.
            let result = if incremental && retrieved.is_none() {
                run_scan_incremental(
                    &store,
                    &keyset,
                    &cfg.cache_dir,
                    &cfg.index_dir,
                    &state_path,
                    &path,
                    specs_file.as_deref(),
                    judgments.as_deref(),
                    tiers,
                    out.as_deref(),
                    color.as_deref(),
                    strict,
                    changed_only,
                    hook.as_deref(),
                    &base_chain,
                    blend,
                    limits,
                    verbose,
                )
            } else {
                // Hook adjudication is delta-scoped by definition; without
                // the incremental changed-file gate there is no delta, so the
                // lane cannot run (the scan itself is unaffected).
                if hook.is_some() {
                    eprintln!(
                        "note: --hook agent adjudication is delta-scoped and only runs with \
                         --incremental (and without --retrieved); proceeding deterministic-only"
                    );
                }
                run_scan(
                    &store,
                    &keyset,
                    &cfg.index_dir,
                    &state_path,
                    &path,
                    retrieved.as_deref(),
                    specs_file.as_deref(),
                    judgments.as_deref(),
                    tiers,
                    out.as_deref(),
                    color.as_deref(),
                    strict,
                    include_tests,
                    blend,
                    hook.is_some(),
                    limits,
                    verbose,
                )
            };
            // After the scan, never before: the check it starts can install
            // a new cache, and that must apply to the NEXT run only.
            let model_lane = rvl_model::ModelConfig::load(&path).is_ok_and(|c| c.decision_model);
            autosync::after_scan(&cfg, specs_file.is_none(), model_lane);
            result
        }
        Cmd::Report {
            path,
            retrieved,
            specs_file,
            oss_only,
            incremental,
            json,
            out,
            queue,
            combine,
        } if combine.is_empty() => run_report(
            &store,
            &keyset,
            &cfg.index_dir,
            &path.unwrap_or_else(|| PathBuf::from(".")),
            retrieved.as_deref(),
            specs_file.as_deref(),
            tier_filter(oss_only, &cfg.org_key),
            incremental,
            json,
            out.as_deref(),
            queue,
        ),
        Cmd::Report {
            json, out, combine, ..
        } => run_report_combine(&combine, json, out.as_deref()),
        Cmd::Explain {
            id,
            path,
            retrieved,
            specs_file,
            judgments,
            color,
        } => run_explain(
            &store,
            &keyset,
            tier_filter(false, &cfg.org_key),
            &state_path,
            &id,
            &path.unwrap_or_else(|| PathBuf::from(".")),
            retrieved.as_deref(),
            specs_file.as_deref(),
            judgments.as_deref(),
            color.as_deref(),
        ),
        Cmd::Suppress {
            id,
            path,
            reason,
            expires,
            retrieved,
            specs_file,
            judgments,
        } => run_suppress(
            &store,
            &keyset,
            tier_filter(false, &cfg.org_key),
            &state_path,
            &id,
            path.as_deref(),
            reason.as_deref(),
            expires.as_deref(),
            retrieved.as_deref(),
            specs_file.as_deref(),
            judgments.as_deref(),
        ),
        Cmd::Sync {
            background: true,
            model,
        } => Ok(autosync::background(&cfg, &store, &keyset, model)),
        Cmd::Model {
            cmd: ModelCmd::Sync,
        } => {
            if cfg.org_key.is_empty() && !cfg.offline {
                eprintln!(
                    "the decision model needs an API key: set RVL_API_KEY (or `api_key` in \
                     ~/.revelara/config.yaml)"
                );
                return Ok(ExitCode::FAILURE);
            }
            let outcome = autosync::sync_model(&cfg, &keyset)?;
            if outcome.is_current() || outcome == rvl_cache::model::ModelSyncOutcome::Offline {
                println!("{}", outcome.message());
                Ok(ExitCode::SUCCESS)
            } else {
                eprintln!("{}", outcome.message());
                Ok(ExitCode::FAILURE)
            }
        }
        Cmd::Sync {
            background: false, ..
        } => {
            // Tiered sync. The OSS vocabulary tier syncs with
            // NO credentials — the public binary works out of the box; the
            // commercial tier still requires the org key. No-key is no longer
            // an error: it is the OSS-only install, and the exit code is
            // governed by the only tier that applies.
            let oss_store = store.subdir_store(rvl_cache::OSS_DIR)?;
            let oss_fetcher = OssHttpFetcher {
                base_url: cfg.base_url.clone(),
            };
            {
                use std::io::Write;
                print!("oss tier: ");
                let _ = std::io::stdout().flush();
            }
            let oss_outcome = rvl_cache::sync(&oss_store, &oss_fetcher, &keyset, cfg.offline);
            autosync::note_if_current(&cfg.cache_dir, [Some(&oss_outcome)]);
            let oss_code = report(&oss_outcome);
            if cfg.org_key.is_empty() {
                if !cfg.offline {
                    eprintln!(
                        "note: no API key; the commercial judgment lanes were not synced. \
                         Set RVL_API_KEY (or `api_key` in ~/.revelara/config.yaml) to layer them."
                    );
                }
                return Ok(oss_code);
            }
            let fetcher = HttpFetcher {
                base_url: cfg.base_url,
                org_key: cfg.org_key,
            };
            {
                use std::io::Write;
                print!("commercial tier: ");
                let _ = std::io::stdout().flush();
            }
            // A keyed install's exit code stays governed by the commercial
            // sync, exactly as before this slice; an OSS hiccup is reported
            // above but must not fail a healthy commercial sync.
            let outcome = rvl_cache::sync(&store, &fetcher, &keyset, cfg.offline);
            autosync::note_if_current(&cfg.cache_dir, [Some(&outcome)]);
            Ok(report(&outcome))
        }
        Cmd::Index { cmd } => match cmd {
            IndexCmd::Init { path, retrieved } => {
                run_index_build(&cfg, path, retrieved, None, false)
            }
            IndexCmd::Reindex {
                path,
                retrieved,
                files,
                detach,
            } => run_index_build(&cfg, path, retrieved, files, detach),
            IndexCmd::Status => {
                match open_packet_index(&cfg.index_dir, rvl_index::DEFAULT_OPEN_TIMEOUT) {
                    Ok(idx) => {
                        println!(
                            "{} file(s) indexed at {}",
                            idx.len()?,
                            cfg.index_dir.display()
                        );
                        Ok(ExitCode::SUCCESS)
                    }
                    // A busy index is a normal transient state, not a broken
                    // one. Say so plainly instead of reporting it as a
                    // failure to open the database.
                    Err(e) if e.downcast_ref::<rvl_index::IndexBusy>().is_some() => {
                        eprintln!("{e}");
                        Ok(ExitCode::FAILURE)
                    }
                    Err(e) => Err(e),
                }
            }
        },
        Cmd::Cache { cmd } => match cmd {
            CacheCmd::Import { artifact, sig } => {
                let sig = sig.unwrap_or_else(|| {
                    let mut p = artifact.clone().into_os_string();
                    p.push(".sig");
                    PathBuf::from(p)
                });
                Ok(report(&store.import(&artifact, &sig, &keyset)?))
            }
            CacheCmd::Status => {
                // Both tiers report; an absent OSS tier on an
                // older install is normal and says how to get one.
                let oss_store = store.subdir_store(rvl_cache::OSS_DIR)?;
                match oss_store.load(&keyset, &rvl_cache::today_utc()) {
                    Ok(loaded) => {
                        println!("{}", loaded.summary_line(rvl_cache::Tier::Oss));
                        if let Some(note) = loaded.staleness_line(rvl_cache::Tier::Oss) {
                            println!("{note}");
                        }
                    }
                    Err(_) => {
                        println!("oss tier: not installed (run '{BIN} sync' - no API key needed)")
                    }
                }
                match store.load(&keyset, &rvl_cache::today_utc()) {
                    Ok(loaded) => {
                        println!("{}", loaded.summary_line(rvl_cache::Tier::Commercial));
                        println!("artifact sha256 {}", loaded.artifact_sha256);
                        if let Some(hint) = &loaded.upgrade_hint {
                            println!("{hint}");
                        }
                        if let Some(note) = loaded.staleness_line(rvl_cache::Tier::Commercial) {
                            println!("{note}");
                        }
                    }
                    Err(_) => {
                        println!(
                            "no spec cache installed; run '{BIN} sync' or '{BIN} cache import'"
                        )
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            CacheCmd::Keys { json } => {
                // The same tiered load a scan performs, so the queue is
                // measured against the specs a scan would actually judge with.
                let oss_store = store.subdir_store(rvl_cache::OSS_DIR)?;
                let tiers = rvl_cache::load_tiered(
                    &store,
                    &oss_store,
                    &keyset,
                    &rvl_cache::today_utc(),
                    tier_filter(false, &cfg.org_key),
                );
                let specs = match tiers.spec_texts()? {
                    Some((base, overlay)) => {
                        let mut cache = rvl_spec::SpecCache::load(&base)?;
                        if let Some(overlay) = &overlay {
                            cache.merge(rvl_spec::SpecCache::load(overlay)?);
                        }
                        Some(cache)
                    }
                    None => None,
                };
                let artifact_loaded = specs.is_some();
                let queue = rvl_config::key_ledger::mint_queue(&specs.unwrap_or_default());
                if json {
                    let mut doc = serde_json::to_value(&queue)?;
                    doc["artifact_loaded"] = artifact_loaded.into();
                    println!("{}", serde_json::to_string_pretty(&doc)?);
                } else {
                    print!(
                        "{}",
                        config_lane::render_key_report(&queue, artifact_loaded)
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Cmd::Skills { cmd } => run_skills(&cfg, cmd),
        Cmd::Plugin { cmd } => run_plugin(&cfg, cmd),
        // Data and onboarding commands (Init/Hook/Login/Logout/Status/
        // Risk/Control/Knowledge/Incident/Evidence/Feedback/Bugreport)
        // returned before the store opened, above.
        Cmd::Init { .. }
        | Cmd::Hook { .. }
        | Cmd::Version
        | Cmd::Doctor { .. }
        | Cmd::Service { .. }
        | Cmd::Login
        | Cmd::Logout
        | Cmd::Status
        | Cmd::Risk { .. }
        | Cmd::Control { .. }
        | Cmd::Factor { .. }
        | Cmd::Compliance { .. }
        | Cmd::Knowledge { .. }
        | Cmd::Incident { .. }
        | Cmd::Evidence { .. }
        | Cmd::Feedback { .. }
        | Cmd::Bugreport { .. }
        | Cmd::Config { .. }
        | Cmd::Stpa { .. }
        | Cmd::Completion { .. } => {
            unreachable!("data commands dispatch before the store opens")
        }
    }
}

/// Rust sets SIGPIPE to SIG_IGN before main, so writing to a closed pipe
/// returns EPIPE and `println!` panics. A scanner is piped into `head`,
/// `less`, and `grep -q` constantly; restore the default disposition so the
/// process dies quietly the way every other unix tool does.
#[cfg(unix)]
fn restore_default_sigpipe() {
    // SAFETY: setting a signal disposition to the OS default before any
    // output happens; no handler state to race with.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn restore_default_sigpipe() {}

/// The mechanical steps of an orchestrated scan (the `/rvl:scan` skill),
/// which the skill once carried as scripts and a report template. None of
/// them scans, reads the spec cache or uses the network.
#[derive(clap::Subcommand)]
enum ScanTool {
    /// Print the residual-scoping digest of a scan document.
    ///
    /// Reads the document that `scan --out` wrote and prints what the engine
    /// settled (ENGINE_DIGEST, COVERED_CLASSES), the sites it left undecided
    /// (UNDECIDED), and the ADJUDICATION_LIST of at most 20 runtime sites,
    /// lever `judge` first, then `bounds`, then `no_spec`. A document whose
    /// schema is not `rvl-scan/v1` is refused.
    Digest {
        /// The scan document (`scan --out <file>`).
        engine_doc: PathBuf,
    },
    /// Rebuild the findings files of a submit directory from the lens outputs.
    ///
    /// Reads `<SCAN_DIR>.lens/*.json` and writes one
    /// `03-findings-<lens>.json` per lens, plus `03-findings-engine.json`
    /// with `--engine`. Maps lens fields to the
    /// submission schema, assigns each finding the component of
    /// `01-stack.json` with the longest matching path, scores it, and prints
    /// LENS_DIGEST. Every run starts from the lens files, so it is safe to
    /// run again with another patch. A run that fails changes nothing.
    Finalize {
        /// The submit directory, as later given to `scan --scan-dir`.
        scan_dir: PathBuf,
        /// The scan document (`scan --out <file>`). Its findings become
        /// `03-findings-engine.json`, less the suppressed ones.
        #[arg(long)]
        engine: Option<PathBuf>,
        /// Judgments to apply, as JSON: `findings` (per `<lens>#<n>`:
        /// `control_codes`, `corroboration`, `corroboration_strength`,
        /// `substantiation_strength`, `graph_evidence`, `extends`), `drop`
        /// (a list of `<lens>#<n>`), `control_categories` and `catalog_meta`.
        #[arg(long)]
        patch: Option<PathBuf>,
        /// The risk register (`risk list --format=json`). A finding whose
        /// patch entry has `extends: <risk code>` takes that risk's title and
        /// control codes; a second finding on the same risk is dropped.
        #[arg(long)]
        register: Option<PathBuf>,
        /// The scan mode written to every findings file.
        #[arg(long, default_value = "quick", value_parser = ["quick", "deep"])]
        mode: String,
        /// Business criticality, 0.0 to 1.0: written to every findings file,
        /// and a factor of each lens score.
        #[arg(long, default_value_t = 0.0)]
        crit: f64,
    },
    /// Print the sections of the scan report that are pure data, as Markdown.
    ///
    /// Reads the document that `scan --out` wrote and prints the Gate section
    /// (every BLOCKING, ADVISORY and SUPPRESSED row as the engine wrote it; a
    /// suppressed row is shown with a flag, never left out) and the Coverage
    /// engine line and language roll-call. With `--scan-dir`, also prints the
    /// "Not Assessable From Code" rows: the practice controls among the
    /// control codes of the findings files, with the `/rvl:assess-*` skill
    /// for each. A document whose schema is not `rvl-scan/v1` is refused.
    Report {
        /// The scan document (`scan --out <file>`).
        engine_doc: PathBuf,
        /// The submit directory, after `scan finalize` wrote its
        /// `03-findings-*.json` files.
        #[arg(long)]
        scan_dir: Option<PathBuf>,
    },
}

/// `scan digest`, `scan finalize` and `scan report`. A failure prints one
/// line and exits 1, with nothing on stdout.
fn run_scan_tool(tool: ScanTool) -> anyhow::Result<ExitCode> {
    let mut out = std::io::stdout().lock();
    match tool {
        ScanTool::Digest { engine_doc } => rvl_data::scan_digest::run(&engine_doc, &mut out),
        ScanTool::Finalize {
            scan_dir,
            engine,
            patch,
            register,
            mode,
            crit,
        } => rvl_data::scan_finalize::run(
            &rvl_data::scan_finalize::FinalizeArgs {
                scan_dir,
                engine,
                patch,
                register,
                mode,
                crit,
            },
            &mut out,
        ),
        ScanTool::Report {
            engine_doc,
            scan_dir,
        } => rvl_data::scan_report::run(&engine_doc, scan_dir.as_deref(), &mut out),
    }
    // `main` prints the outermost message alone; these errors carry the file
    // in their context.
    .map_err(|e| anyhow::anyhow!("{e:#}"))?;
    Ok(ExitCode::SUCCESS)
}

#[derive(clap::Subcommand)]
enum ServiceCmd {
    /// Check this repo's service identity against the org catalog
    /// (read-only; --fix appends commented candidates only).
    Check {
        /// Append the commented candidate declarations for undeclared
        /// components to .revelara.yaml. Never edits existing lines.
        #[arg(long)]
        fix: bool,
    },
}

fn main() -> ExitCode {
    restore_default_sigpipe();
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_go_major_version_suffix_names_the_module_before_it() {
        for (client_type, want) in [
            ("example.com/acme/sqlkit/v5.Tx", "sqlkit.Tx"),
            ("example.com/acme/cachekit/v9.Client", "cachekit.Client"),
            ("example.com/acme/httpkit.Client", "httpkit.Client"),
            ("example.com/acme/v1api.Client", "v1api.Client"),
            ("example.com/acme/version.Client", "version.Client"),
            ("example.com/acme/kit/v1.Client", "v1.Client"),
            ("example.com/acme/kit/v.Client", "v.Client"),
            ("v5.Tx", "v5.Tx"),
            ("net/http.Client", "http.Client"),
        ] {
            assert_eq!(short_client_type(client_type), want, "{client_type}");
        }
    }

    /// One rule with a weak and a strong finding is graded strong, in either
    /// order: the grade never depends on which file sorts first.
    #[test]
    fn a_rule_with_weak_and_strong_findings_gets_the_strong_grade_in_either_order() {
        let finding = |file: &str, class| rvl_content::ContentFinding {
            rule_id: "dsn_password".into(),
            description: String::new(),
            severity: "high".into(),
            file: file.into(),
            line: 1,
            entropy: 0.0,
            masked: String::new(),
            class,
            local_host: false,
        };
        let weak = finding("a.env", rvl_content::CredentialClass::WeakLiteral);
        let strong = finding("b.env", rvl_content::CredentialClass::StrongLiteral);
        for findings in [
            vec![weak.clone(), strong.clone()],
            vec![strong.clone(), weak.clone()],
        ] {
            let judged = content_judgments(&findings);
            let migration = judged.iter().find(|j| j.scope == "migration").unwrap();
            assert_eq!(migration.severity, "high", "{judged:#?}");
            assert_eq!(migration.fix, SECRETS_FIX);
        }
        let only_weak = content_judgments(&[weak]);
        let migration = only_weak.iter().find(|j| j.scope == "migration").unwrap();
        assert_eq!(migration.severity, "medium");
        assert_eq!(migration.fix, WEAK_SECRET_FIX);
    }

    #[test]
    fn the_model_budget_is_the_setting_held_under_a_hook_and_inside_the_scan_budget() {
        use std::time::Duration;
        let cfg = rvl_model::ModelConfig {
            budget: Duration::from_secs(150),
            ..Default::default()
        };
        let secs = Duration::from_secs;
        assert_eq!(model_budget(&cfg, false, None), secs(150));
        assert_eq!(model_budget(&cfg, true, None), secs(60), "a hook holds it");
        assert_eq!(model_budget(&cfg, false, Some(secs(90))), secs(90));
        assert_eq!(model_budget(&cfg, true, Some(secs(30))), secs(30));
        let short = rvl_model::ModelConfig {
            budget: secs(20),
            ..Default::default()
        };
        assert_eq!(model_budget(&short, true, None), secs(20), "lower is kept");
    }

    /// The end-of-scan rule at an injected wall time: a hook scan past its
    /// budget is cut by it, its `--out` document says the budget was spent and
    /// its verdict line is not clean; inside the budget, or without a hook,
    /// the result is the normal one.
    #[test]
    fn a_hook_scan_past_its_budget_is_cut_and_never_clean() {
        use std::time::Duration;
        let ten = budget::Limits::start(Some(Duration::from_secs(10)), None);
        let end = |hook: bool, elapsed: u64| {
            let mut steps = budget::Steps::new(ten, hook);
            steps.ended("retrieving call sites");
            let (cut, overran) = end_of_scan(&steps, false, Duration::from_secs(elapsed));
            // As the incremental path renders it.
            let coverage = render::Coverage {
                resolved: 1,
                total: 1,
                unread_fails: !(hook && cut),
                budget_cut: cut,
                budget_ran_over: overran.map(str::to_string),
                ..Default::default()
            };
            let doc = out_doc::build(&[], &coverage, None, &[], &[], &[], None, None, None, 0);
            let doc = serde_json::to_value(doc).unwrap();
            let text = render::render_ladder(&[], coverage, None, "0.1s", false);
            (
                cut,
                overran,
                doc["coverage"]["scan_budget_spent"].clone(),
                text,
            )
        };

        let (cut, overran, spent, text) = end(true, 29);
        assert!(cut);
        assert!(overran.is_some());
        assert_eq!(spent, true);
        assert!(text.contains("NOT CLEAN"), "{text}");
        assert!(text.contains("ran past its budget in"), "{text}");
        assert!(!text.contains("commit clean"), "{text}");

        for (hook, elapsed) in [(true, 4), (false, 29)] {
            let (cut, overran, spent, text) = end(hook, elapsed);
            assert!(!cut, "hook {hook}, {elapsed}s");
            assert_eq!(overran, None);
            assert_eq!(spent, false);
            assert!(text.contains("commit clean"), "{text}");
        }

        // A cut retrieval names itself; the rule adds no step to it.
        let steps = budget::Steps::new(ten, true);
        assert_eq!(
            end_of_scan(&steps, true, Duration::from_secs(29)),
            (true, None)
        );
    }

    /// `--strict` refuses a hook scan that ran over, and only one that did.
    #[test]
    fn strict_refuses_a_hook_scan_that_ran_over() {
        let ten = budget::Limits::start(Some(std::time::Duration::from_secs(10)), None);
        let err = refuse_overrun(true, &ten, Some("agent adjudication")).unwrap_err();
        assert!(err.to_string().contains("in agent adjudication"), "{err}");
        assert!(refuse_overrun(false, &ten, Some("agent adjudication")).is_ok());
        assert!(refuse_overrun(true, &ten, None).is_ok());
    }

    // --- the detached reindex log stays bounded ---

    /// A log under the cap is left alone: rotating on every spawn would throw
    /// away the history the log exists to keep.
    #[test]
    fn a_detached_log_under_the_cap_is_not_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let log = detached_log_path(dir.path());
        std::fs::write(&log, "warm 1\n").unwrap();

        rotate_detached_log(&log, 64);

        assert_eq!(std::fs::read_to_string(&log).unwrap(), "warm 1\n");
        assert!(!rotated_log_path(&log).exists());
    }

    /// Over the cap, the log becomes the one kept generation and the earlier
    /// generation is dropped, so the pair never holds more than about twice
    /// the cap.
    #[test]
    fn a_detached_log_over_the_cap_replaces_the_previous_generation() {
        let dir = tempfile::tempdir().unwrap();
        let log = detached_log_path(dir.path());
        let rotated = rotated_log_path(&log);
        std::fs::write(&rotated, "ancient\n").unwrap();
        std::fs::write(&log, "x".repeat(65)).unwrap();

        rotate_detached_log(&log, 64);

        assert!(!log.exists(), "the next spawn must start a fresh log");
        assert_eq!(std::fs::read_to_string(&rotated).unwrap(), "x".repeat(65));
    }

    /// The first detached warm has no log yet, and that is not an error.
    #[test]
    fn a_missing_detached_log_is_left_missing() {
        let dir = tempfile::tempdir().unwrap();
        let log = detached_log_path(dir.path());

        rotate_detached_log(&log, 64);

        assert!(!log.exists());
        assert!(!rotated_log_path(&log).exists());
    }

    /// The reason this rotates instead of truncating: a warm that is still
    /// alive when the next one spawns must not have its output cut. Its
    /// handle follows the file, so what it writes afterwards is still whole.
    #[cfg(unix)]
    #[test]
    fn a_warm_still_writing_keeps_its_output_across_a_rotation() {
        use std::io::Write;
        let dir = tempfile::tempdir().unwrap();
        let log = detached_log_path(dir.path());
        let mut writer = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log)
            .unwrap();
        writer.write_all("y".repeat(65).as_bytes()).unwrap();

        rotate_detached_log(&log, 64);
        writer.write_all(b"\nstill here\n").unwrap();

        let kept = std::fs::read_to_string(rotated_log_path(&log)).unwrap();
        assert_eq!(kept, format!("{}\nstill here\n", "y".repeat(65)));
    }

    #[test]
    fn a_commercial_tier_with_no_api_specs_over_real_sites_is_flagged() {
        assert!(empty_api_corpus(true, 0, 12));
    }

    /// The OSS tier legitimately ships apis: [] (it is vocabulary, never
    /// judgment), so an OSS-only install must not be told its cache is broken.
    #[test]
    fn the_oss_only_install_is_not_flagged() {
        assert!(!empty_api_corpus(false, 0, 12));
    }

    /// Nothing to abstain on, nothing to warn about: a docs-only commit under
    /// --changed-only has no call sites, and a warning there is noise.
    #[test]
    fn no_call_sites_means_nothing_abstained() {
        assert!(!empty_api_corpus(true, 0, 0));
    }

    #[test]
    fn a_populated_commercial_tier_is_not_flagged() {
        assert!(!empty_api_corpus(true, 1, 12));
    }

    #[test]
    fn the_warning_names_the_tier_the_lever_and_the_escalation() {
        let w = empty_api_corpus_warning();
        assert!(
            w.starts_with("warning: the commercial spec cache carries 0 API specs"),
            "{w}"
        );
        assert!(w.contains("abstain as no_spec"), "{w}");
        assert!(w.contains("sync"), "{w}");
        assert!(w.contains("report it"), "{w}");
    }

    // --- judgments ship in the signed cache ---

    /// The judgments section exactly as the factory publishes it: one ratified
    /// blocking promotion for an unbounded `requests.get` on a production path.
    fn cache_judgments_json() -> serde_json::Value {
        serde_json::json!([{
            "api": "requests.get",
            "scope": "runtime",
            "verdict": "surface",
            "severity": "high",
            "fix": "Pass timeout=(connect, read); requests defaults to NO timeout. RC-019.",
            "control": "RC-019"
        }])
    }

    /// One violating site, triaged and rendered exactly the way a scan does it,
    /// so the returned findings are the ones the gate counts.
    fn ladder_for(judgments: &[rvl_triage::ClassJudgment]) -> Vec<render::Finding> {
        let sites = vec![rvl_core::Site {
            file_path: "svc/http.py".into(),
            line_number: 12,
            client_type: "requests".into(),
            method: "get".into(),
            ..Default::default()
        }];
        let verdicts = vec![(
            sites[0].site_key(),
            rvl_core::Verdict::Violates,
            "no bound anywhere".to_string(),
        )];
        triage_to_findings(
            &rvl_triage::triage(&sites, &verdicts, judgments),
            None,
            &Locked::new(None),
        )
    }

    // --- the ladder's sentence follows the spec's default bound ---

    /// The class the scan actually triages for one unbounded site of
    /// `<client_type>.<method>`, rendered through the same path a scan uses.
    fn description_for(
        client_type: &str,
        method: &str,
        specs: Option<&rvl_spec::SpecCache>,
    ) -> String {
        let sites = vec![rvl_core::Site {
            file_path: "svc/http.py".into(),
            line_number: 12,
            client_type: client_type.into(),
            method: method.into(),
            ..Default::default()
        }];
        let verdicts = vec![(
            sites[0].site_key(),
            rvl_core::Verdict::Violates,
            "no bound anywhere and the search was complete".to_string(),
        )];
        let items = rvl_triage::triage(&sites, &verdicts, &[]);
        let findings = triage_to_findings(&items, specs, &Locked::new(None));
        assert_eq!(findings.len(), 1);
        findings[0].description.clone()
    }

    #[test]
    fn a_class_with_no_default_bound_data_never_claims_the_library_hangs() {
        // the false claim. Both the no-cache path and a cache
        // whose spec predates the field must stop at the verified half.
        let no_cache = description_for("openai.OpenAI", "create", None);
        assert!(
            !no_cache.contains("hang indefinitely"),
            "unevidenced library claim: {no_cache}"
        );

        let pre_175 = rvl_spec::SpecCache::load(
            r#"{"apis":[{"type":"openai.OpenAI","method":"create","blocking":"yes",
                 "confidence":0.9}],"configs":[]}"#,
        )
        .unwrap();
        let old = description_for("openai.OpenAI", "create", Some(&pre_175));
        assert!(
            !old.contains("hang indefinitely"),
            "a cache without the field must behave exactly like no data: {old}"
        );
        assert_eq!(no_cache, old, "existing caches keep the honest wording");
        assert!(old.contains("nothing in this repository bounds how long it can run"));
    }

    #[test]
    fn a_spec_declaring_no_default_still_produces_the_strong_claim() {
        // `requests` genuinely has no default. Once the spec SAYS so, the
        // serious finding must read exactly as seriously as it used to.
        let specs = rvl_spec::SpecCache::load(
            r#"{"apis":[{"type":"requests","method":"get","blocking":"yes",
                 "confidence":0.9,"default_bound":{"kind":"none"}}],"configs":[]}"#,
        )
        .unwrap();
        let d = description_for("requests", "get", Some(&specs));
        assert!(d.contains("applies no default of its own"), "{d}");
        assert!(d.contains("it can hang indefinitely"), "{d}");
    }

    #[test]
    fn a_spec_declaring_a_default_names_the_sdk_fallback() {
        let specs = rvl_spec::SpecCache::load(
            r#"{"apis":[{"type":"openai.OpenAI","method":"create","blocking":"yes",
                 "confidence":0.9,"default_bound":{"kind":"seconds","seconds":600.0}}],
               "configs":[]}"#,
        )
        .unwrap();
        let d = description_for("openai.OpenAI", "create", Some(&specs));
        assert!(
            d.contains("falls back to the openai.OpenAI default of 600s"),
            "{d}"
        );
        assert!(d.contains("far too long for a request path"), "{d}");
        assert!(!d.contains("hang indefinitely"), "{d}");
    }

    // --- a default measured per package version ---

    /// A schema 2 cache: `sdk.Client.create` measured at sdk 3.1.0,
    /// `subprocess.run` at CPython 3.14, `net/http.Client.Do` at go1.26.8.
    const PER_VERSION: &str = r#"{"apis":[
         {"type":"sdk.Client","method":"create","blocking":"yes","confidence":0.9,
          "default_bounds":[{"package":"sdk","version":"3.1.0","kind":"seconds",
                             "seconds":600,"attempts":3}]},
         {"type":"subprocess","method":"run","blocking":"yes","confidence":0.9,
          "default_bounds":[{"package":"std","version":"3.14","kind":"none"}]},
         {"type":"net/http.Client","method":"Do","blocking":"yes","confidence":0.9,
          "default_bounds":[{"package":"std","version":"go1.26.8","kind":"none"}]}],
       "configs":[]}"#;

    /// The finding sentence for one violating site at `file_path`, in a
    /// repository holding `files`.
    fn description_in_repo(
        client_type: &str,
        method: &str,
        specs: &str,
        file_path: &str,
        files: &[(&str, &str)],
    ) -> String {
        let dir = tempfile::tempdir().unwrap();
        for (rel, contents) in files {
            std::fs::write(dir.path().join(rel), contents).unwrap();
        }
        let specs = rvl_spec::SpecCache::load(specs).unwrap();
        let sites = vec![rvl_core::Site {
            file_path: file_path.into(),
            line_number: 12,
            client_type: client_type.into(),
            method: method.into(),
            ..Default::default()
        }];
        let verdicts = vec![(
            sites[0].site_key(),
            rvl_core::Verdict::Violates,
            "no bound anywhere and the search was complete".to_string(),
        )];
        let items = rvl_triage::triage(&sites, &verdicts, &[]);
        let findings = triage_to_findings(&items, Some(&specs), &Locked::new(Some(dir.path())));
        assert_eq!(findings.len(), 1);
        findings[0].description.clone()
    }

    const UV_LOCK_310: &str = "[[package]]\nname = \"sdk\"\nversion = \"3.1.0\"\n";

    #[test]
    fn a_per_version_default_applies_at_the_locked_version() {
        let d = description_in_repo(
            "sdk.Client",
            "create",
            PER_VERSION,
            "svc/app.py",
            &[("uv.lock", UV_LOCK_310)],
        );
        assert!(d.contains("default of 600s (10m) per attempt"), "{d}");
        assert!(d.contains("makes 3 attempts by default"), "{d}");
    }

    #[test]
    fn another_locked_version_is_not_measured_and_shows_no_value() {
        let d = description_in_repo(
            "sdk.Client",
            "create",
            PER_VERSION,
            "svc/app.py",
            &[("requirements.txt", "sdk==3.2.0\n")],
        );
        assert!(
            d.ends_with("the sdk.Client default is not measured for this version (sdk 3.2.0)"),
            "{d}"
        );
        assert!(!d.contains("600s") && !d.contains("attempts"), "{d}");
    }

    #[test]
    fn an_unknown_version_is_not_measured() {
        let d = description_in_repo(
            "sdk.Client",
            "create",
            PER_VERSION,
            "svc/app.py",
            &[("requirements.txt", "sdk>=3.0\n")],
        );
        assert!(
            d.ends_with("not measured for this version (sdk, version unknown)"),
            "{d}"
        );
        assert!(!d.contains("600s"), "{d}");
    }

    #[test]
    fn two_locked_versions_of_one_package_apply_neither() {
        let d = description_in_repo(
            "sdk.Client",
            "create",
            PER_VERSION,
            "svc/app.py",
            &[
                ("uv.lock", UV_LOCK_310),
                ("requirements.txt", "sdk==3.2.0\n"),
            ],
        );
        assert!(
            d.contains("the repository locks more than one version of sdk (3.1.0, 3.2.0)"),
            "{d}"
        );
        assert!(!d.contains("600s"), "{d}");
    }

    #[test]
    fn the_python_standard_library_minor_from_python_version() {
        let d = description_in_repo(
            "subprocess",
            "run",
            PER_VERSION,
            "svc/app.py",
            &[(".python-version", "3.14.1\n")],
        );
        assert!(d.contains("applies no default of its own"), "{d}");
        let other = description_in_repo(
            "subprocess",
            "run",
            PER_VERSION,
            "svc/app.py",
            &[(".python-version", "3.13\n")],
        );
        assert!(
            other.ends_with("not measured for this version (the standard library 3.13)"),
            "{other}"
        );
    }

    #[test]
    fn the_python_standard_library_minor_from_a_dockerfile() {
        let d = description_in_repo(
            "subprocess",
            "run",
            PER_VERSION,
            "svc/app.py",
            &[(
                "Dockerfile",
                "FROM python:3.14-slim\nCMD [\"python\", \"app.py\"]\n",
            )],
        );
        assert!(d.contains("applies no default of its own"), "{d}");
    }

    #[test]
    fn the_go_standard_library_from_go_mod() {
        let d = description_in_repo(
            "net/http.Client",
            "Do",
            PER_VERSION,
            "cmd/main.go",
            &[(
                "go.mod",
                "module example.com/app\n\ngo 1.26\n\ntoolchain go1.26.8\n",
            )],
        );
        assert!(d.contains("applies no default of its own"), "{d}");
        // The same repository's Python minor is not the Go release.
        let python = description_in_repo(
            "subprocess",
            "run",
            PER_VERSION,
            "svc/app.py",
            &[("go.mod", "module example.com/app\n\ngo 1.26.8\n")],
        );
        assert!(
            python.ends_with("(the standard library, version unknown)"),
            "{python}"
        );
    }

    #[test]
    fn a_schema_1_spec_is_read_as_before_whatever_the_repository_locks() {
        let schema_1 = r#"{"apis":[{"type":"sdk.Client","method":"create","blocking":"yes",
             "confidence":0.9,"default_bound":{"kind":"seconds","seconds":600.0}}],
           "configs":[]}"#;
        let d = description_in_repo(
            "sdk.Client",
            "create",
            schema_1,
            "svc/app.py",
            &[("requirements.txt", "sdk==9.9.9\n")],
        );
        assert!(
            d.contains("falls back to the sdk.Client default of 600s"),
            "{d}"
        );
        assert!(!d.contains("not measured"), "{d}");
    }

    // --- blocking by design, end to end ---

    /// The intents are spliced in so the before/after pair differs in EXACTLY
    /// one field per row and nothing else.
    fn corpus(with_intent: bool) -> String {
        let field = |role: &str| {
            if with_intent {
                format!(r#","blocking_intent":{{"kind":"by_design","role":"{role}"}}"#)
            } else {
                String::new()
            }
        };
        format!(
            r#"{{"apis":[
                 {{"type":"uvicorn","method":"run","blocking":"yes","bounded_by":["none"],
                   "confidence":1.0{server}}},
                 {{"type":"sys.stdout","method":"write","blocking":"yes","bounded_by":["none"],
                   "confidence":0.9{stream}}},
                 {{"type":"sys.stderr","method":"write","blocking":"yes","bounded_by":["none"],
                   "confidence":0.967{stream}}},
                 {{"type":"requests","method":"post","blocking":"yes","bounded_by":["call_arg"],
                   "confidence":1.0,"unbounded_sentinels":["None"],
                   "default_bound":{{"kind":"none"}}}},
                 {{"type":"subprocess","method":"run","blocking":"yes","bounded_by":["call_arg"],
                   "confidence":1.0,"unbounded_sentinels":["None"],
                   "default_bound":{{"kind":"none"}}}}
               ],"configs":[]}}"#,
            server = field("server_main_loop"),
            stream = field("stream_write"),
        )
    }

    /// Run the real pipeline — propagate, triage, ladder rows — over one site
    /// per class, and return (finding descriptions, by-design coverage).
    fn scan_classes(specs_json: &str) -> (Vec<String>, (usize, Vec<String>)) {
        let specs = rvl_spec::SpecCache::load(specs_json).expect("corpus must parse");
        let sites: Vec<rvl_core::Site> = [
            ("uvicorn", "run"),
            ("sys.stdout", "write"),
            ("sys.stderr", "write"),
            ("requests", "post"),
            ("subprocess", "run"),
        ]
        .iter()
        .enumerate()
        .map(|(i, (t, m))| rvl_core::Site {
            file_path: "backend/app/main.py".into(),
            line_number: i as u32 + 1,
            client_type: (*t).into(),
            method: (*m).into(),
            ..Default::default()
        })
        .collect();
        let findings = rvl_propagate::propagate_all(
            &sites,
            &specs,
            &rvl_spec::ServedBound::None,
            &std::collections::HashMap::new(),
            &|_, _| None,
            None,
        );
        let verdicts: Vec<_> = sites
            .iter()
            .zip(findings.iter())
            .map(|(s, f)| (s.site_key(), f.verdict, f.reason.clone()))
            .collect();
        let items = rvl_triage::triage(&sites, &verdicts, &[]);
        let rows: Vec<String> = triage_to_findings(&items, Some(&specs), &Locked::new(None))
            .into_iter()
            .map(|f| f.description)
            .collect();
        (rows, by_design_coverage(&findings))
    }

    #[test]
    fn by_design_classes_leave_the_ladder_and_the_defects_stay_byte_identical() {
        let (before, before_cov) = scan_classes(&corpus(false));
        let (after, _) = scan_classes(&corpus(true));

        // BEFORE: the reported bug. All five classes ask for a timeout, and
        // three of them are asking for something meaningless.
        assert_eq!(before.len(), 5);
        assert!(
            before.iter().any(|d| d.starts_with("uvicorn.run")),
            "{before:#?}"
        );
        assert!(before.iter().any(|d| d.starts_with("sys.stdout.write")));
        assert!(before.iter().any(|d| d.starts_with("sys.stderr.write")));
        assert_eq!(before_cov.0, 0, "nothing is by-design without the field");

        // AFTER: the three by-design classes produce no remediation row.
        assert_eq!(after.len(), 2, "{after:#?}");
        for gone in ["uvicorn.run", "sys.stdout.write", "sys.stderr.write"] {
            assert!(
                !after.iter().any(|d| d.starts_with(gone)),
                "{gone} must not ask for a deadline: {after:#?}"
            );
        }

        // REGRESSION PROOF: the genuine defects are byte-identical, sentence
        // for sentence, before and after.
        let defect = |rows: &[String], class: &str| -> String {
            rows.iter()
                .find(|d| d.starts_with(class))
                .unwrap_or_else(|| panic!("{class} must still be reported: {rows:#?}"))
                .clone()
        };
        for class in ["requests.post", "subprocess.run"] {
            assert_eq!(defect(&before, class), defect(&after, class), "{class}");
            assert!(
                defect(&after, class).contains("it can hang indefinitely"),
                "the genuine defect keeps its full force"
            );
        }
    }

    #[test]
    fn the_suppressed_classes_are_counted_and_named_in_coverage() {
        // Suppression without accounting is indistinguishable from a scanner
        // that stopped looking, so the count and the identities must survive
        // into COVERAGE.
        let (_, (count, classes)) = scan_classes(&corpus(true));
        assert_eq!(count, 3);
        assert_eq!(
            classes,
            vec![
                "sys.stderr.write (stream write)",
                "sys.stdout.write (stream write)",
                "uvicorn.run (server main loop)",
            ]
        );
        let cov = render::Coverage {
            resolved: 5,
            total: 5,
            by_design: count,
            by_design_classes: classes,
            ..Default::default()
        };
        let out = render::render_ladder(&[], cov, None, "0.1s", false);
        assert!(out.contains("3 sites block by design"), "{out}");
        assert!(out.contains("uvicorn.run (server main loop)"), "{out}");
        assert!(
            out.contains("waiting is the contract"),
            "the line must say why there is no finding: {out}"
        );
    }

    #[test]
    fn a_cache_without_the_intent_field_renders_no_by_design_line() {
        // Compatibility: today's fleet caches carry nothing, so the coverage
        // block must look exactly as it does now.
        let (_, (count, classes)) = scan_classes(&corpus(false));
        assert_eq!(count, 0);
        assert!(classes.is_empty());
        let cov = render::Coverage {
            resolved: 5,
            total: 5,
            ..Default::default()
        };
        let out = render::render_ladder(&[], cov, None, "0.1s", false);
        assert!(!out.contains("by design"), "{out}");
    }

    #[test]
    fn judgments_load_from_the_signed_cache_with_no_flag() {
        // The report's core defect: judgments were readable ONLY from
        // --judgments, so a plain `rvl scan .` had nothing to grade with.
        let js = resolve_judgments(Some(&cache_judgments_json()), None, false).unwrap();
        assert_eq!(js.len(), 1, "the cache's corpus must load with no flag");
        assert_eq!(js[0].api, "requests.get");
        assert_eq!(js[0].scope, "runtime");
        assert_eq!(js[0].severity, "high");
        assert_eq!(js[0].control, "RC-019");
    }

    #[test]
    fn cache_judgments_produce_a_blocking_finding() {
        // The whole point. `blocking_count > 0` is verbatim the `blocked`
        // predicate that becomes EXIT_BLOCKED (3) in run_scan; cli.rs asserts
        // the process status itself.
        let js = resolve_judgments(Some(&cache_judgments_json()), None, false).unwrap();
        let findings = ladder_for(&js);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "high");
        assert_eq!(findings[0].control, "RC-019");
        assert!(
            render::blocking_count(&findings) > 0,
            "a ratified high-severity judgment must produce a BLOCKING row: {findings:?}"
        );
    }

    #[test]
    fn a_cache_without_judgments_stays_advisory() {
        // NEW BINARY / OLD CACHE, and any deployment that publishes no corpus:
        // the finding still surfaces, it is simply ungraded. Advisory is the
        // floor; nothing is ever dropped.
        for source in [None, Some(serde_json::json!([]))] {
            let js = resolve_judgments(source.as_ref(), None, false).unwrap();
            assert!(js.is_empty());
            let findings = ladder_for(&js);
            assert_eq!(findings.len(), 1, "the finding must still surface");
            assert!(
                findings[0].severity.is_empty(),
                "an unjudged class has no severity"
            );
            assert_eq!(
                render::blocking_count(&findings),
                0,
                "unjudged must never block"
            );
        }
    }

    /// the retrieval census rides the helper's repo_config, and
    /// must survive into the stream that feeds COVERAGE rather than being
    /// parsed and dropped like every other repo-scoped field once was.
    #[test]
    fn a_retrieved_stream_carries_its_retrieval_census() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("stream.jsonl");
        std::fs::write(
            &p,
            r#"{"kind":"repo_config","snapshot_id":"x","constructions":[],"retrieval":[{"lang":"go","calls_resolved":900,"candidates":40,"unretrieved":{"io.ReadAll":3}}]}"#,
        )
        .unwrap();
        let stream = resolve_packet_stream(
            Some(p.as_path()),
            dir.path(),
            false,
            false,
            false,
            &budget::Limits::none(),
        )
        .unwrap();
        assert_eq!(stream.retrieval.len(), 1);
        assert_eq!(stream.retrieval[0].candidates, 40);
        assert_eq!(stream.retrieval[0].unretrieved.get("io.ReadAll"), Some(&3));
    }

    #[test]
    fn the_judgments_flag_overrides_the_cache() {
        // --judgments survives as a dev override only. When both are present
        // the file wins outright: a half-merge would grade some classes from an
        // unverified source and some from a signed one, with no way to tell
        // which did what.
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("dev_judgments.json");
        std::fs::write(
            &p,
            r#"[{"api":"requests.get","scope":"runtime","verdict":"surface","severity":"low","fix":"dev","control":"RC-000"}]"#,
        )
        .unwrap();

        let js =
            resolve_judgments(Some(&cache_judgments_json()), Some(p.as_path()), false).unwrap();
        assert_eq!(js.len(), 1);
        assert_eq!(
            js[0].severity, "low",
            "the override must win over the cache"
        );
        assert_eq!(js[0].control, "RC-000");
        // ...and the override demotes the class off the gate, which is exactly
        // why it has to be announced.
        assert_eq!(render::blocking_count(&ladder_for(&js)), 0);
    }

    #[test]
    fn a_malformed_cache_judgments_section_degrades_to_advisory() {
        // One bad publish must not stop every commit in the fleet. Degrade
        // loudly (stderr) rather than failing the scan.
        let bad = serde_json::json!([{"scope": "runtime", "verdict": "surface"}]);
        let js = resolve_judgments(Some(&bad), None, false).unwrap();
        assert!(js.is_empty(), "a malformed corpus grades nothing");
        assert_eq!(render::blocking_count(&ladder_for(&js)), 0);
    }

    #[test]
    fn a_language_present_only_as_testdata_is_incidental() {
        // A C# file in a production path is NOT incidental.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("scripts/checks/testdata/matrix/csharp-pro")).unwrap();
        std::fs::write(
            root.join("scripts/checks/testdata/matrix/csharp-pro/csharp_pro.cs"),
            "class C {}\n",
        )
        .unwrap();
        assert!(
            language_is_incidental(root, Lang::CSharp),
            "a lone testdata .cs is incidental"
        );

        std::fs::create_dir_all(root.join("src/api")).unwrap();
        std::fs::write(root.join("src/api/Handler.cs"), "class H {}\n").unwrap();
        assert!(
            !language_is_incidental(root, Lang::CSharp),
            "a production-path .cs makes the language non-incidental"
        );
    }

    // Serializes tests that mutate process-global env so they don't race.
    // Shared with `embedded_helpers`' own tests: both move HOME and
    // RVL_HELPER_DIR, and a second mutex over the same process-wide state
    // is not a lock at all (see `embedded_helpers::env_lock`).
    use crate::embedded_helpers::env_lock;

    // --- A language present only as test material ---

    /// A Go repo that carries one Rust fixture and one C# fixture, the shape
    /// that made every scan spawn rustindex and look for csindex.
    fn polyglot_with_fixtures() -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::write(root.join("go.mod"), "module x\n").unwrap();
        std::fs::write(root.join("main.go"), "package main\n").unwrap();
        for (dir, file) in [("rust-pro", "rust_pro.rs"), ("csharp-pro", "csharp_pro.cs")] {
            let d = root.join("scripts/checks/testdata/matrix").join(dir);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(file), "// fixture\n").unwrap();
        }
        tmp
    }

    #[test]
    fn a_language_found_only_in_test_material_is_skipped_and_counted() {
        let tmp = polyglot_with_fixtures();
        let root = tmp.path();
        let langs = detect_languages(root);
        assert_eq!(langs, vec![Lang::Go, Lang::Rust, Lang::CSharp]);
        assert_eq!(
            test_material_only_languages(root, &langs),
            vec![(Lang::Rust, 1), (Lang::CSharp, 1)],
            "the fixtures are detected, and named with their file count"
        );
    }

    #[test]
    fn one_source_file_outside_test_paths_makes_a_language_present() {
        let tmp = polyglot_with_fixtures();
        let root = tmp.path();
        // scripts/ is dev-only, not test material: real code someone runs.
        std::fs::write(root.join("scripts/gen.rs"), "fn main() {}\n").unwrap();
        let langs = detect_languages(root);
        assert_eq!(
            test_material_only_languages(root, &langs),
            vec![(Lang::CSharp, 1)]
        );
    }

    #[test]
    fn a_project_file_makes_a_language_present_unless_it_is_a_fixture_too() {
        let tmp = polyglot_with_fixtures();
        let root = tmp.path();
        // A manifest that ships with the fixture is part of the fixture.
        std::fs::write(
            root.join("scripts/checks/testdata/matrix/rust-pro/Cargo.toml"),
            "[package]\n",
        )
        .unwrap();
        let langs = detect_languages(root);
        assert_eq!(
            test_material_only_languages(root, &langs),
            vec![(Lang::Rust, 2), (Lang::CSharp, 1)]
        );
        // A crate whose only sources are its tests is still a real crate.
        std::fs::create_dir_all(root.join("tools/bench/tests")).unwrap();
        std::fs::write(root.join("tools/bench/Cargo.toml"), "[package]\n").unwrap();
        std::fs::write(root.join("tools/bench/tests/it.rs"), "\n").unwrap();
        assert_eq!(
            test_material_only_languages(root, &langs),
            vec![(Lang::CSharp, 1)]
        );
    }

    #[test]
    fn a_repo_that_is_only_test_material_skips_nothing() {
        // The risk in the other direction: with no language really present,
        // the test material IS the repo, and skipping it would scan nothing.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        std::fs::create_dir_all(root.join("testdata")).unwrap();
        std::fs::write(root.join("testdata/a.go"), "package a\n").unwrap();
        std::fs::write(root.join("testdata/b.cs"), "class B {}\n").unwrap();
        let langs = detect_languages(root);
        assert_eq!(langs, vec![Lang::Go, Lang::CSharp]);
        assert!(test_material_only_languages(root, &langs).is_empty());
    }

    /// An executable that records that it ran and prints one honest
    /// repo-scoped record, so the lane reads as scanned with zero sites.
    #[cfg(unix)]
    fn recording_helper(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
        let ran = dir.join(format!("{name}.ran"));
        let script = dir.join(name);
        rvl_testgate::write_executable(
            &script,
            &format!(
                "#!/bin/sh\ntouch '{}'\necho '{}'\necho '{}'\n",
                ran.display(),
                r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[]}"#,
                r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"x","files_total":1,"files_parsed":1}"#
            ),
        );
        (script, ran)
    }

    #[cfg(unix)]
    #[test]
    fn a_scan_does_not_spawn_the_helper_of_a_test_material_only_language() {
        let _guard = env_lock();
        let tmp = polyglot_with_fixtures();
        let helpers = tempfile::tempdir().unwrap();
        let (go, go_ran) = recording_helper(helpers.path(), "goindex");
        let (rs, rs_ran) = recording_helper(helpers.path(), "rustindex");
        let (cs, cs_ran) = recording_helper(helpers.path(), "csindex");
        std::env::set_var("RVL_GOINDEX", &go);
        std::env::set_var("RVL_RUSTINDEX", &rs);
        std::env::set_var("RVL_CSINDEX", &cs);
        let default = resolve_packet_stream(
            None,
            tmp.path(),
            false,
            false,
            false,
            &budget::Limits::none(),
        );
        let default_ran = (go_ran.exists(), rs_ran.exists(), cs_ran.exists());
        let with_tests = resolve_packet_stream(
            None,
            tmp.path(),
            false,
            true,
            false,
            &budget::Limits::none(),
        );
        let with_tests_ran = (go_ran.exists(), rs_ran.exists(), cs_ran.exists());
        for v in ["RVL_GOINDEX", "RVL_RUSTINDEX", "RVL_CSINDEX"] {
            std::env::remove_var(v);
        }

        let stream = default.expect("the scan completes");
        assert_eq!(
            default_ran,
            (true, false, false),
            "only the language that is really present runs its helper"
        );
        // NOT SILENT. The skipped languages are in the roll-call, by name and
        // with a count, and they are not degradations: nothing went wrong.
        let skipped: Vec<(&str, &str)> = stream
            .status
            .iter()
            .filter(|s| s.state == render::LangState::Skipped)
            .map(|s| (s.lang.as_str(), s.detail.as_str()))
            .collect();
        assert_eq!(skipped, vec![("Rust", "1 file"), ("C#", "1 file")]);
        assert!(stream.degraded.is_empty(), "{:?}", stream.degraded);
        assert!(stream.total_failure.is_none());
        assert_eq!(
            stream.retrievers.len(),
            1,
            "no retriever was resolved for a skipped lane"
        );

        // --include-tests asks for test material, so the skip is off.
        let stream = with_tests.expect("the scan completes");
        assert_eq!(with_tests_ran, (true, true, true));
        assert!(stream
            .status
            .iter()
            .all(|s| s.state != render::LangState::Skipped));
    }

    // --- Changed-only scoping ---

    #[test]
    fn changed_only_keeps_sites_in_the_delta_and_drops_the_rest() {
        // The reported gap: a one-file docs commit reported the same nine rows
        // as a nine-file Java commit, because --incremental reuses the INDEX
        // but still reports the whole repo.
        let changed = changed_set(&["src/a.go".into(), "src/b.go".into()]);
        assert!(site_is_changed("src/a.go", &changed));
        assert!(site_is_changed("src/b.go", &changed));
        assert!(!site_is_changed("src/untouched.go", &changed));
    }

    #[test]
    fn changed_only_normalizes_leading_dot_slash() {
        // Helpers emit repo-relative paths and the index computes its own; a
        // "./" on one side must not silently drop every finding, which would
        // be a vacuous gate (shipped exactly that class of bug).
        let changed = changed_set(&["./src/a.go".into()]);
        assert!(site_is_changed("src/a.go", &changed));
        let changed = changed_set(&["src/a.go".into()]);
        assert!(site_is_changed("./src/a.go", &changed));
    }

    #[test]
    fn an_empty_delta_scopes_to_nothing_not_to_everything() {
        // The failure direction that matters. If the changed set is empty and
        // the filter fell open, a hook would report the entire repo while
        // claiming to be change-scoped -- worse than not scoping at all,
        // because it looks correct.
        let changed = changed_set(&[]);
        assert!(!site_is_changed("src/a.go", &changed));
    }

    // --- Retriever abstain vs error, and per-language degradation ---

    fn degraded(lang: Lang, kind: DegradeKind) -> LangDegradation {
        LangDegradation {
            lang,
            kind,
            reason: "test".into(),
        }
    }

    #[test]
    fn an_unread_language_counts_on_a_change_only_when_the_change_has_its_code() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::create_dir_all(root.join("testdata")).unwrap();
        for f in ["src/a.go", "src/b.py", "testdata/c.py"] {
            std::fs::write(root.join(f), "x\n").unwrap();
        }
        let failed = [degraded(Lang::Python, DegradeKind::Failed)];
        let changed = |files: &[&str]| files.iter().map(|f| f.to_string()).collect::<Vec<_>>();
        // A Go-only change is not marked by the Python helper.
        assert!(unread_changed_langs(root, &changed(&["src/a.go"]), &failed).is_empty());
        // Nor is a change whose Python is test material only.
        assert!(
            unread_changed_langs(root, &changed(&["src/a.go", "testdata/c.py"]), &failed)
                .is_empty()
        );
        // A deleted file is not code the scan could read.
        assert!(unread_changed_langs(root, &changed(&["src/gone.py"]), &failed).is_empty());
        assert_eq!(
            unread_changed_langs(root, &changed(&["src/a.go", "./src/b.py"]), &failed),
            vec!["Python".to_string()]
        );
    }

    #[test]
    fn abstain_is_a_distinct_exit_code_from_error() {
        // The helper contract's whole point: a deliberate decline must not be
        // indistinguishable from a crash. rustindex exits 2 from its generic
        // error arm and cindex exits 2 on usage, so 2 cannot mean "declined".
        assert_eq!(
            classify_helper_exit(Some(HELPER_EXIT_ABSTAIN)),
            DegradeKind::Abstained
        );
        for code in [1, 2, 101, 127] {
            assert_eq!(
                classify_helper_exit(Some(code)),
                DegradeKind::Failed,
                "exit {code} is a failure, not a decline"
            );
        }
        // Killed by a signal. Not a decline: the helper never got to decide.
        assert_eq!(classify_helper_exit(None), DegradeKind::Failed);
    }

    /// The whole guard turns on telling two zeros apart, so the
    /// two zeros get a test each.
    #[test]
    fn a_stream_with_no_recognizable_record_is_not_a_scan() {
        // What the bug actually emitted: one line of JSON whose `kind` is
        // empty, because the helper bailed before doing any work and then
        // serialised its zero-valued struct anyway.
        let bug = r#"{"kind":"","snapshot_id":"","constructions":null}"#;
        assert_eq!(recognized_records(bug), 0);
        assert!(empty_stream_degradation(Lang::Go, bug).is_some());
        assert!(empty_stream_degradation(Lang::Go, "").is_some());
        assert_eq!(
            empty_stream_degradation(Lang::Go, bug).unwrap().0,
            DegradeKind::Failed
        );

        // THE OTHER ZERO, and the false positive that would make this guard
        // unusable: the helper loaded the code, wrote its repo-scoped record,
        // and there were simply no call sites. Common and legitimate.
        let honest =
            r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[]}"#;
        assert_eq!(recognized_records(honest), 1);
        assert!(empty_stream_degradation(Lang::Go, honest).is_none());

        // A stream of sites needs no repo-scoped record to prove it ran.
        let sites = "{\"site_key\":\"a.go:1:C:Do\"}\n{\"site_key\":\"a.go:2:C:Do\"}\n";
        assert_eq!(recognized_records(sites), 2);
        assert!(empty_stream_degradation(Lang::Go, sites).is_none());

        // The other repo-scoped kinds the sibling helpers emit.
        for k in [
            "retrieval_stats",
            "rust_workspace_provenance",
            "repo_structure",
        ] {
            let line = format!("{{\"kind\":\"{k}\",\"snapshot_id\":\"x\"}}");
            assert_eq!(recognized_records(&line), 1, "{k}");
        }
        // Whitespace after the colon must not defeat the check.
        assert!(has_non_empty_kind(r#"{"kind" : "repo_config"}"#));
        assert!(!has_non_empty_kind(r#"{"kind": ""}"#));
    }

    /// The guard may only speak for helpers whose contract it can rely on,
    /// and since pyindex and csindex gained their unconditional
    /// `retrieval_stats` record that is ALL SEVEN. Before that the guard was
    /// blind for Python and C#: a pyindex bailing early with zero output was
    /// recorded as `scanned, 0 sites` — the exact bug, invisible.
    #[test]
    fn every_helper_is_contracted_to_emit_a_repo_scoped_record() {
        for lang in [
            Lang::Go,
            Lang::TypeScript,
            Lang::Java,
            Lang::Rust,
            Lang::CCpp,
            Lang::Python,
            Lang::CSharp,
        ] {
            assert!(helper_emits_repo_scoped_record(lang), "{lang}");
            assert!(
                empty_stream_degradation(lang, "").is_some(),
                "an empty stream from {lang} must degrade the lane"
            );
        }
        // The honest zero for the two newly covered helpers: their stats
        // record proves the run happened, and zero sites is a real answer.
        let py = r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"x","lang":"python","files_total":3,"files_parsed":3,"files_failed":0,"sites":0}"#;
        assert!(empty_stream_degradation(Lang::Python, py).is_none());
        let cs = r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"x","lang":"csharp","files_total":1,"files_parsed":1,"files_failed":0,"sites":0}"#;
        assert!(empty_stream_degradation(Lang::CSharp, cs).is_none());
    }

    /// A helper that ran and read none of its files has scanned nothing,
    /// whatever it exited with; one that read them and found no site has.
    #[test]
    fn a_helper_that_read_none_of_its_files_fails_the_lane() {
        let stats = |total: u64, parsed: u64| {
            format!(
                r#"{{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"x","files_total":{total},"files_parsed":{parsed}}}"#
            )
        };
        let (kind, reason) =
            unread_files_degradation(Lang::Java, &stats(2, 0), Some(2)).expect("read none of two");
        assert_eq!(kind, DegradeKind::Failed);
        assert!(
            reason.contains("read none of the 2 Java files it was given"),
            "{reason}"
        );
        assert!(unread_files_degradation(Lang::Java, &stats(2, 1), Some(2)).is_none());
        assert!(unread_files_degradation(Lang::Java, &stats(0, 0), Some(0)).is_none());
        // Batches sum: one batch reading nothing is not a lane reading nothing.
        let batches = format!("{}\n{}", stats(1, 0), stats(1, 1));
        assert!(unread_files_degradation(Lang::Go, &batches, Some(2)).is_none());

        // No record of what it read: given files and no site, it read none.
        let repo =
            r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[]}"#;
        let (_, reason) =
            unread_files_degradation(Lang::Go, repo, Some(1)).expect("no record, no site");
        assert!(
            reason.contains("read none of the 1 Go file it was given"),
            "{reason}"
        );
        assert!(unread_files_degradation(Lang::Rust, repo, None).is_some());
        assert!(unread_files_degradation(Lang::Go, repo, Some(0)).is_none());
        let site = r#"{"site_key":"a.go:1:http.Client:Get","file_path":"a.go"}"#;
        assert!(unread_files_degradation(Lang::Go, site, Some(1)).is_none());
    }

    #[test]
    fn one_language_degrading_does_not_sink_the_scan() {
        let d = vec![degraded(Lang::Rust, DegradeKind::Abstained)];
        assert!(retrieval_verdict(2, &d, false).is_ok());
    }

    #[test]
    fn a_helper_error_also_degrades_by_default() {
        // --strict's help text promises this for errors too: "Fail CLOSED when
        // ... a retriever errors (CI). Default is fail-open."
        let d = vec![degraded(Lang::Rust, DegradeKind::Failed)];
        assert!(retrieval_verdict(2, &d, false).is_ok());
    }

    #[test]
    fn strict_makes_any_degradation_fatal() {
        for kind in [DegradeKind::Abstained, DegradeKind::Failed] {
            let d = vec![degraded(Lang::Rust, kind)];
            assert!(
                retrieval_verdict(2, &d, true).is_err(),
                "--strict must refuse a partial answer"
            );
        }
    }

    #[test]
    fn every_language_degrading_is_reported_but_no_longer_aborts() {
        // The false-pass guard, RESHAPED by an earlier change. Degrading to
        // zero languages must never be quiet -- a clean report over nothing
        // scanned is the one outcome that must not happen -- but it must also
        // not throw away the lanes that need no retriever at all.
        //
        // So it now returns the summary instead of an error, and COVERAGE
        // renders it as "call-site lane INCOMPLETE".
        let d = vec![
            degraded(Lang::Rust, DegradeKind::Abstained),
            degraded(Lang::Go, DegradeKind::Failed),
        ];
        let note = retrieval_verdict(2, &d, false)
            .expect("total failure degrades, it does not abort")
            .expect("and it must produce a note, never silence");
        assert!(
            note.contains("every detected language") && note.contains("Go"),
            "the note must say nothing was scanned AND name the languages: {note}"
        );
    }

    #[test]
    fn strict_still_makes_total_retrieval_failure_fatal() {
        // --strict is exactly the mode that wants the abort, and it keeps it.
        let d = vec![degraded(Lang::Go, DegradeKind::Failed)];
        let err = retrieval_verdict(1, &d, true).unwrap_err();
        assert!(err.to_string().contains("every detected language"), "{err}");
    }

    #[test]
    fn a_healthy_scan_produces_no_note_at_all() {
        assert!(retrieval_verdict(2, &[], false).unwrap().is_none());
        // Partial degradation is not total failure: some languages scanned, so
        // the call-site lane is real and carries no INCOMPLETE banner.
        let d = vec![degraded(Lang::Go, DegradeKind::Failed)];
        assert!(retrieval_verdict(3, &d, false).unwrap().is_none());
    }

    #[test]
    fn a_clean_run_is_unaffected() {
        assert!(retrieval_verdict(2, &[], false).is_ok());
        assert!(retrieval_verdict(2, &[], true).is_ok());
    }

    #[test]
    fn resolved_helper_provenance_is_named_in_the_coverage_block() {
        // The scan must SAY which helper file ran and where it came from.
        let cov = render::Coverage {
            resolved: 10,
            total: 12,
            retrievers: vec![
                render::RetrieverInfo {
                    lang: "Python".into(),
                    path: "/home/u/.local/bin/pyindex.py".into(),
                    source: "PATH".into(),
                    drift: None,
                },
                render::RetrieverInfo {
                    lang: "Go".into(),
                    path: "/opt/rvl/goindex".into(),
                    source: "bundled".into(),
                    drift: None,
                },
            ],
            ..Default::default()
        };
        let out = render::render_lang_status(&cov, false);
        assert!(out.contains("retrievers:"), "got: {out}");
        assert!(
            out.contains("/home/u/.local/bin/pyindex.py (PATH)"),
            "got: {out}"
        );
        assert!(out.contains("/opt/rvl/goindex (bundled)"), "got: {out}");
    }

    /// cindex's stats for the SAME call with and without its
    /// header. The clean record is not a partial parse; the truncated one is,
    /// and the note says how much was lost and why.
    #[test]
    fn an_incomplete_parse_is_read_off_the_retrieval_stats_record() {
        let clean = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"c_cpp","mode":"allowlist","tus_total":1,"tus_parsed":1,"tus_failed":0,"tus_incomplete":0,"tus_incomplete_paths":[],"includes_missing":0,"decls_unresolved":0,"calls_callee_unresolved":0,"cpp_files_skipped_no_db":0}"#;
        assert_eq!(incomplete_parse_note(clean), None);
        // A helper that predates the field is not accused of anything.
        let old = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"python","files_total":1,"files_parsed":1,"files_failed":0,"sites":0}"#;
        assert_eq!(incomplete_parse_note(old), None);

        let truncated = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"c_cpp","mode":"allowlist","tus_total":1,"tus_parsed":1,"tus_failed":0,"tus_incomplete":1,"tus_incomplete_paths":["src/a.c"],"includes_missing":1,"decls_unresolved":7,"calls_callee_unresolved":0,"cpp_files_skipped_no_db":0}"#;
        let note = incomplete_parse_note(truncated).expect("a truncated parse is reported");
        assert!(note.contains("1 of 1 translation unit"), "{note}");
        assert!(note.contains("1 header not found"), "{note}");
        assert!(note.contains("7 undeclared identifiers"), "{note}");

        // A batched run carries one record per batch: they SUM.
        let batched = format!("{truncated}\n{truncated}\n");
        let note = incomplete_parse_note(&batched).unwrap();
        assert!(note.contains("2 of 2 translation units"), "{note}");
        assert!(note.contains("2 headers not found"), "{note}");
    }

    /// rustindex records a workspace it did not hand to
    /// rust-analyzer because of its size. The lane is then partial, with the
    /// reason; a run that indexed everything is not.
    #[test]
    fn an_oversized_rust_workspace_is_read_off_the_provenance_record() {
        let clean = r#"{"kind":"rust_workspace_provenance","crate_limit":600,"workspaces_too_large":0,"workspaces":[{"path":"","crates":7,"indexed":true}]}"#;
        assert_eq!(rust_too_large_note(clean), None);
        // A helper that predates the field is not accused of anything.
        let old =
            r#"{"kind":"rust_workspace_provenance","workspaces":[{"path":"","indexed":true}]}"#;
        assert_eq!(rust_too_large_note(old), None);
        let big = r#"{"kind":"rust_workspace_provenance","crate_limit":600,"workspaces_too_large":2,"workspaces":[{"path":"","crates":2015,"indexed":false,"too_large":"workspace . (2015 crates) is over the 600-crate limit"},{"path":"x","crates":3,"indexed":true},{"path":"y","crates":900,"indexed":false,"too_large":"workspace y (900 crates) is over the 600-crate limit"}]}"#;
        assert_eq!(
            rust_too_large_note(big).as_deref(),
            Some(
                "workspace . (2015 crates) is over the 600-crate limit; workspace y (900 crates) \
                 is over the 600-crate limit; not indexed, to bound rust-analyzer memory \
                 (RVL_RUSTINDEX_MAX_CRATES raises the limit)"
            )
        );
    }

    #[test]
    fn degraded_languages_are_named_in_the_coverage_block() {
        // Silence would trade a loud crash for a quiet false pass. The user has
        // to be able to see that a language was skipped, and which kind of
        // skip it was.
        let cov = render::Coverage {
            resolved: 10,
            total: 12,
            degraded: vec![
                render::DegradedLang {
                    lang: "Rust".into(),
                    abstained: true,
                    not_installed: false,
                    reason: "no cargo workspace".into(),
                },
                render::DegradedLang {
                    lang: "Java".into(),
                    abstained: false,
                    not_installed: false,
                    reason: "exit 2".into(),
                },
            ],
            ..Default::default()
        };
        let out = render::render_coverage_degradations(&cov, false);
        assert!(out.contains("Rust: abstained"), "got: {out}");
        assert!(out.contains("no cargo workspace"), "got: {out}");
        assert!(out.contains("Java: retriever failed"), "got: {out}");
        // "abstained" and "failed" must not be rendered with the same word,
        // or the distinction the exit code buys is thrown away at the last step.
        assert!(!out.contains("Java: abstained"), "got: {out}");
    }

    #[test]
    fn strip_detach_removes_only_the_detach_flag() {
        let args = vec![
            "index".to_string(),
            "reindex".to_string(),
            "--detach".to_string(),
            "/some/repo".to_string(),
            "--files".to_string(),
            "a.go,b.go".to_string(),
        ];
        assert_eq!(
            strip_detach_args(args),
            vec!["index", "reindex", "/some/repo", "--files", "a.go,b.go"],
            "everything except --detach must survive, or the child re-forks forever"
        );
    }

    fn touch(path: &Path) {
        std::fs::write(path, "").unwrap();
    }

    #[test]
    fn structure_violations_render_advisory_never_blocking() {
        let violate = rvl_structure::StructureFinding {
            control: "RC-033",
            control_name: "unit test coverage",
            verdict: rvl_core::Verdict::Violates,
            reason: "no test files: go (40 source files)".into(),
            evidence: vec![],
            detail: "the list the reason counts".into(),
            fix: "add unit tests".into(),
            severity: "medium",
            weak: false,
        };
        let satisfies = rvl_structure::StructureFinding {
            control: "RC-006",
            control_name: "incident runbooks",
            verdict: rvl_core::Verdict::Satisfies,
            reason: "runbook directory present".into(),
            evidence: vec!["docs/runbooks".into()],
            detail: String::new(),
            fix: String::new(),
            severity: "",
            weak: true,
        };
        let fs = structure_to_findings(&[violate, satisfies]);
        assert_eq!(fs.len(), 1, "only violations surface in the ladder");
        let f = &fs[0];
        assert_eq!(f.control, "RC-033", "control code rides into the ladder");
        assert_eq!(
            f.detail, "the list the reason counts",
            "the detail rides too"
        );
        assert_eq!(
            f.class_rule, "repo_structure.RC-033",
            "waiver key lets suppress/.revelara.yaml target it"
        );
        assert_eq!(
            render::classify(f),
            render::Section::Advisory,
            "a structural shape must never block a commit"
        );
    }

    #[test]
    fn live_scan_structure_findings_inventory_the_tree() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example.com/x\n").unwrap();
        for i in 0..6 {
            std::fs::write(
                dir.path().join(format!("f{i}.go")),
                "package x\nfunc F() {}\n",
            )
            .unwrap();
        }
        let fs = resolve_structure_findings(None, "", dir.path());
        assert!(
            fs.iter().any(|f| f.control == "RC-033"),
            "an untested live tree must surface RC-033: {fs:?}"
        );
    }

    /// the `--out` rows carry EVERY control's verdict, not just
    /// the violations the ladder shows, under one repo-level site id.
    #[test]
    fn structure_lane_emits_one_eval_row_per_control() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("go.mod"), "module example.com/x\n").unwrap();
        for i in 0..6 {
            std::fs::write(
                dir.path().join(format!("f{i}.go")),
                "package x\nfunc F() {}\n",
            )
            .unwrap();
        }
        let lane = resolve_structure_lane(None, "", dir.path());
        let classes: Vec<&str> = lane.rows.iter().map(|r| r.class.as_str()).collect();
        assert_eq!(
            classes,
            [
                "repo_structure.RC-033",
                "repo_structure.RC-057",
                "repo_structure.RC-034",
                "repo_structure.RC-070",
                "repo_structure.RC-006",
                "repo_structure.RC-027",
                "repo_structure.RC-040",
                "repo_structure.RC-052",
                "repo_structure.RC-016",
                "repo_structure.RC-049",
                "repo_structure.RC-045",
                "repo_structure.RC-002",
                "repo_structure.RC-069",
            ]
        );
        let snapshot = snapshot_name(dir.path());
        for r in &lane.rows {
            assert_eq!(r.site_id, out_doc::STRUCTURE_SITE_ID);
            assert_eq!(r.snapshot_id, snapshot);
            assert!(!r.reason.is_empty(), "every verdict states why: {r:?}");
        }
        assert_eq!(lane.rows[0].verdict, "violates");
        // The ladder keeps its violations-only view of the same verdicts.
        let violating = lane.rows.iter().filter(|r| r.verdict == "violates").count();
        assert_eq!(lane.ladder.len(), violating);
        assert!(violating < lane.rows.len(), "non-violations are rows too");
    }

    #[test]
    fn retrieved_stream_without_a_record_yields_no_structure_rows() {
        let lane = resolve_structure_lane(
            Some(Path::new("prebuilt.jsonl")),
            r#"{"file_path":"a.go","line_number":1,"func":"Do","client_type":"c"}"#,
            Path::new("."),
        );
        assert!(lane.rows.is_empty(), "no record, no rows: {:?}", lane.rows);
    }

    #[test]
    fn retrieved_stream_without_a_record_yields_no_structure_findings() {
        // A prebuilt stream may predate the G7 retriever; no facts means no
        // findings — never a fabricated inventory of the CURRENT directory,
        // which is a different repo than the stream describes.
        let fs = resolve_structure_findings(
            Some(Path::new("prebuilt.jsonl")),
            r#"{"file_path":"a.go","line_number":1,"func":"Do","client_type":"c"}"#,
            Path::new("."),
        );
        assert!(fs.is_empty(), "no record, no findings: {fs:?}");
    }

    #[test]
    fn detect_go_only() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("main.go"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Go]);
    }

    #[test]
    fn detect_python_only() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("app.py"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Python]);
    }

    #[test]
    fn detect_both_is_go_then_python() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("main.go"));
        touch(&dir.path().join("app.py"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Go, Lang::Python]);
    }

    // Identical code yielded 30 sites named .ts and 0 named .js,
    // with no abstention and exit 0, because detection took only .ts/.tsx.
    // Express/Node backends without TypeScript were entirely invisible.
    #[test]
    fn plain_javascript_detects_the_typescript_lane() {
        for name in ["server.js", "app.jsx", "mod.mjs", "legacy.cjs"] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), "const x = 1;\n").unwrap();
            assert_eq!(
                detect_languages(dir.path()),
                vec![Lang::TypeScript],
                "{name} must reach the lane that can read it"
            );
        }
    }

    #[test]
    fn a_node_project_with_no_tsconfig_still_detects() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("package.json"), "{\"name\":\"x\"}\n").unwrap();
        assert_eq!(detect_languages(dir.path()), vec![Lang::TypeScript]);
    }

    // A declaration file is types-only and still maps to nothing.
    #[test]
    fn declaration_files_are_still_not_scannable_sources() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("types.d.ts"), "export {};\n").unwrap();
        assert!(detect_languages(dir.path()).is_empty());
    }

    #[test]
    fn detect_typescript_only() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("app.ts"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::TypeScript]);
    }

    #[test]
    fn detect_typescript_via_tsconfig() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("tsconfig.json"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::TypeScript]);
    }

    #[test]
    fn detect_csharp_only() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Service.cs"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::CSharp]);
    }

    #[test]
    fn detect_csharp_via_project_markers() {
        // The marker's NAME varies per project (Svc.csproj, App.sln), so the
        // root probe is extension-driven, unlike go.mod/tsconfig.json.
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Svc.csproj"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::CSharp]);

        let sln = tempfile::tempdir().unwrap();
        touch(&sln.path().join("App.sln"));
        assert_eq!(detect_languages(sln.path()), vec![Lang::CSharp]);
    }

    #[test]
    fn detect_csharp_orders_after_typescript() {
        // Deterministic helper order: Go < Python < TypeScript < CSharp.
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("app.ts"));
        touch(&dir.path().join("Service.cs"));
        assert_eq!(
            detect_languages(dir.path()),
            vec![Lang::TypeScript, Lang::CSharp]
        );
    }

    #[test]
    fn detect_tsx_counts_but_dts_does_not() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("component.tsx"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::TypeScript]);

        // A directory whose only TS file is a `.d.ts` is types-only: no helper.
        let dts_only = tempfile::tempdir().unwrap();
        touch(&dts_only.path().join("types.d.ts"));
        assert!(detect_languages(dts_only.path()).is_empty());
    }

    #[test]
    fn detect_java_only() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("App.java"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Java]);
    }

    #[test]
    fn detect_java_via_marker_files() {
        for marker in ["pom.xml", "build.gradle", "build.gradle.kts"] {
            let dir = tempfile::tempdir().unwrap();
            touch(&dir.path().join(marker));
            assert_eq!(
                detect_languages(dir.path()),
                vec![Lang::Java],
                "{marker} must mark a Java repo"
            );
        }
    }

    #[test]
    fn detect_java_orders_after_typescript() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("app.ts"));
        touch(&dir.path().join("App.java"));
        assert_eq!(
            detect_languages(dir.path()),
            vec![Lang::TypeScript, Lang::Java]
        );
    }

    #[test]
    fn detect_rust_only() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("lib.rs"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Rust]);
    }

    #[test]
    fn detect_rust_via_cargo_toml_marker() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("Cargo.toml"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Rust]);
    }

    #[test]
    fn detect_rust_orders_between_python_and_typescript() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("app.py"));
        touch(&dir.path().join("main.rs"));
        touch(&dir.path().join("app.ts"));
        assert_eq!(
            detect_languages(dir.path()),
            vec![Lang::Python, Lang::Rust, Lang::TypeScript]
        );
    }

    #[test]
    fn detect_rust_skips_target_dir() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("target").join("debug");
        std::fs::create_dir_all(&nested).unwrap();
        touch(&nested.join("build_script.rs"));
        // The only .rs file is under target/, which is skipped.
        assert!(detect_languages(dir.path()).is_empty());
    }

    #[test]
    fn rust_helper_is_an_executable_and_rs_maps_to_rust() {
        assert_eq!(
            classify_helper(Lang::Rust, Path::new("/x/rustindex"), "test").kind,
            HelperKind::Executable
        );
        assert_eq!(Lang::Rust.helper_base(), "rustindex");
        assert_eq!(Lang::Rust.env_override(), "RVL_RUSTINDEX");
        assert_eq!(lang_of_path(Path::new("src/lib.rs")), Some(Lang::Rust));
    }

    #[test]

    fn detect_neither_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("README.md"));
        assert!(detect_languages(dir.path()).is_empty());
    }

    #[test]
    fn detect_c_cpp_via_compile_db_marker() {
        // The compile db is the C/C++ marker even before any source is seen
        // (and the tier gate: db-listed TUs parse with their exact flags).
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("compile_commands.json"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::CCpp]);

        // The CMake build/ layout counts too.
        let cmake = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(cmake.path().join("build")).unwrap();
        touch(&cmake.path().join("build").join("compile_commands.json"));
        assert_eq!(detect_languages(cmake.path()), vec![Lang::CCpp]);
    }

    #[test]
    fn detect_c_cpp_sources_without_a_db_still_detect() {
        // Bare sources ride cindex's allowlist fallback tier; detection must
        // not silently skip them. Headers alone do NOT detect: a header-only
        // tree has no TU to parse.
        for ext in ["c", "cc", "cpp", "cxx"] {
            let dir = tempfile::tempdir().unwrap();
            touch(&dir.path().join(format!("main.{ext}")));
            assert_eq!(detect_languages(dir.path()), vec![Lang::CCpp], "{ext}");
        }
        let headers_only = tempfile::tempdir().unwrap();
        touch(&headers_only.path().join("api.h"));
        assert!(detect_languages(headers_only.path()).is_empty());
    }

    #[test]
    fn detect_order_puts_c_cpp_last() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("main.go"));
        touch(&dir.path().join("native.c"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Go, Lang::CCpp]);
    }

    #[test]
    fn detect_via_marker_files() {
        let dir = tempfile::tempdir().unwrap();
        touch(&dir.path().join("go.mod"));
        touch(&dir.path().join("pyproject.toml"));
        assert_eq!(detect_languages(dir.path()), vec![Lang::Go, Lang::Python]);
    }

    #[test]
    fn detect_skips_vendored_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("node_modules").join("pkg");
        std::fs::create_dir_all(&nested).unwrap();
        touch(&nested.join("bundled.go"));
        // The only .go file is under node_modules, which is skipped.
        assert!(detect_languages(dir.path()).is_empty());
    }

    #[test]
    fn go_helper_argv_is_direct_invocation() {
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/goindex"),
            kind: HelperKind::Executable,
            source: "test".into(),
        };
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        assert_eq!(
            argv,
            vec![
                "/opt/goindex",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo"
            ]
        );
    }

    /// The five helpers that read a list are told where it is, and the two
    /// that take their files from a build system are not.
    #[test]
    fn the_file_list_reaches_the_helpers_that_read_one() {
        for lang in [
            Lang::Go,
            Lang::Python,
            Lang::TypeScript,
            Lang::Java,
            Lang::CSharp,
        ] {
            assert!(lang.helper_reads_file_list(), "{lang}");
        }
        assert!(!Lang::Rust.helper_reads_file_list());
        assert!(!Lang::CCpp.helper_reads_file_list());
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/pyindex.py"),
            kind: HelperKind::PyScript,
            source: "test".into(),
        };
        let with = helper_argv(
            &helper,
            Path::new("/repo"),
            "repo",
            &[],
            Some(Path::new("/tmp/list")),
        );
        assert_eq!(with[with.len() - 2..], ["--file-list", "/tmp/list"]);
        let without = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        assert!(!without.contains(&"--file-list".to_string()));
    }

    /// The list holds each path once, NUL-ended, and is gone after use.
    #[test]
    fn a_file_list_is_nul_separated_and_removed_on_drop() {
        let files = vec!["svc/a b.py".to_string(), "svc/c.py".to_string()];
        let list = FileList::write(&files).unwrap();
        let path = list.path().to_path_buf();
        assert_eq!(std::fs::read(&path).unwrap(), b"svc/a b.py\0svc/c.py\0");
        drop(list);
        assert!(!path.exists());
    }

    /// The shared walk decides what a helper reads: no gitignored file, and
    /// test material held back unless asked for.
    #[test]
    fn helper_sources_hold_back_ignored_files_and_test_material() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir(root.join(".git")).unwrap();
        for f in [
            ".gitignore",
            "svc/app.py",
            "svc/testdata/sample.py",
            "scratch/app.py",
            "web/main.ts",
            "web/testdata/sample.ts",
            "pkg/run.go",
        ] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, if f == ".gitignore" { "scratch/\n" } else { "" }).unwrap();
        }
        let got = helper_sources(root, &[Lang::Python, Lang::TypeScript, Lang::Rust], false);
        assert_eq!(
            got.keys().copied().collect::<Vec<_>>(),
            [Lang::Python, Lang::TypeScript]
        );
        assert_eq!(got[&Lang::Python].files, ["svc/app.py"]);
        assert_eq!(got[&Lang::Python].tests, ["svc/testdata/sample.py"]);
        assert_eq!(got[&Lang::TypeScript].files, ["web/main.ts"]);
        assert_eq!(got[&Lang::TypeScript].tests, ["web/testdata/sample.ts"]);
        let all = helper_sources(root, &[Lang::Python], true);
        assert_eq!(
            all[&Lang::Python].files,
            ["svc/app.py", "svc/testdata/sample.py"]
        );
        assert!(all[&Lang::Python].tests.is_empty());
    }

    #[test]
    fn python_script_argv_runs_under_python3() {
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/pyindex.py"),
            kind: HelperKind::PyScript,
            source: "test".into(),
        };
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        assert_eq!(
            argv,
            vec![
                "python3",
                "/opt/pyindex.py",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo"
            ]
        );
    }

    /// The policy is pure so each rung of the precedence is
    /// pinned without depending on the box the suite runs on.
    #[test]
    fn node_heap_limit_scales_with_the_host_and_yields_to_the_operator() {
        // Derived: half of physical memory, so a 32 GB host gets 16 GB of
        // heap rather than V8's flat 4 GB...
        assert_eq!(node_heap_limit_mb(None, None, Some(32_768)), Some(16_384));
        assert_eq!(node_heap_limit_mb(None, None, Some(8_192)), Some(4_096));
        // ...and never more than the cap, however large the host.
        assert_eq!(
            node_heap_limit_mb(None, None, Some(512 * 1024)),
            Some(NODE_HEAP_CAP_MB)
        );
        // Unknown memory size: say nothing rather than guess.
        assert_eq!(node_heap_limit_mb(None, None, None), None);

        // The explicit override beats everything, including the cap.
        assert_eq!(
            node_heap_limit_mb(Some("24000"), Some("--max-old-space-size=1"), Some(8_192)),
            Some(24_000)
        );
        // 0 opts out: node keeps its own default.
        assert_eq!(node_heap_limit_mb(Some("0"), None, Some(32_768)), None);
        // Garbage is ignored, not fatal and not an opt-out.
        assert_eq!(
            node_heap_limit_mb(Some("lots"), None, Some(8_192)),
            Some(4_096)
        );

        // An operator's NODE_OPTIONS limit is inherited by the child; a
        // command-line flag would silently override it.
        for opts in [
            "--max-old-space-size=2048",
            "--enable-source-maps --max_old_space_size=2048",
        ] {
            assert_eq!(node_heap_limit_mb(None, Some(opts), Some(32_768)), None);
        }
        // Unrelated NODE_OPTIONS do not switch the limit off.
        assert_eq!(
            node_heap_limit_mb(None, Some("--enable-source-maps"), Some(8_192)),
            Some(4_096)
        );
    }

    #[test]
    fn node_abort_hint_names_the_limit_in_force_and_the_override() {
        let set = node_abort_hint(Some(4096));
        assert!(
            set.contains("4096 MB") && set.contains(NODE_HEAP_ENV),
            "{set}"
        );
        let unset = node_abort_hint(None);
        assert!(
            unset.contains("node's own heap limit") && unset.contains(NODE_HEAP_ENV),
            "{unset}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn physical_memory_is_readable_on_unix() {
        assert!(physical_memory_mb().is_some_and(|mb| mb > 0));
    }

    #[test]
    fn ts_node_script_argv_runs_under_node() {
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/tsindex.js"),
            kind: HelperKind::NodeScript,
            source: "test".into(),
        };
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        assert_eq!(
            argv,
            vec![
                "node",
                "/opt/tsindex.js",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo"
            ]
        );
    }

    #[test]
    fn csharp_dll_argv_runs_under_dotnet() {
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/csindex.dll"),
            kind: HelperKind::DotnetAssembly,
            source: "test".into(),
        };
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        assert_eq!(
            argv,
            vec![
                "dotnet",
                "/opt/csindex.dll",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo"
            ]
        );
    }

    #[test]
    fn c_cpp_helper_is_a_direct_executable() {
        assert_eq!(
            classify_helper(Lang::CCpp, Path::new("/x/cindex"), "test").kind,
            HelperKind::Executable
        );
        assert_eq!(Lang::CCpp.helper_base(), "cindex");
        assert_eq!(Lang::CCpp.env_override(), "RVL_CINDEX");
        let argv = helper_argv(
            &classify_helper(Lang::CCpp, Path::new("/opt/cindex"), "test"),
            Path::new("/repo"),
            "repo",
            &[],
            None,
        );
        assert_eq!(
            argv,
            vec![
                "/opt/cindex",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo"
            ]
        );
    }

    #[test]
    fn classify_csharp_dll_is_an_assembly_but_bin_is_executable() {
        assert_eq!(
            classify_helper(Lang::CSharp, Path::new("/x/csindex.dll"), "test").kind,
            HelperKind::DotnetAssembly
        );
        assert_eq!(
            classify_helper(Lang::CSharp, Path::new("/x/csindex"), "test").kind,
            HelperKind::Executable
        );
    }

    #[test]
    fn lang_of_path_maps_cs() {
        assert_eq!(
            lang_of_path(Path::new("svc/Service.cs")),
            Some(Lang::CSharp)
        );
        // A .csproj is a marker for detection, not a retrievable source file.
        assert_eq!(lang_of_path(Path::new("svc/Svc.csproj")), None);
    }

    #[test]
    fn lang_of_path_maps_c_cpp_sources_but_not_headers() {
        assert_eq!(lang_of_path(Path::new("src/io.c")), Some(Lang::CCpp));
        assert_eq!(lang_of_path(Path::new("src/io.cc")), Some(Lang::CCpp));
        assert_eq!(lang_of_path(Path::new("src/io.cpp")), Some(Lang::CCpp));
        assert_eq!(lang_of_path(Path::new("src/io.cxx")), Some(Lang::CCpp));
        // Headers map to no helper: a header edit reaches the scan through
        // the TUs that include it (the include graph in the packet index).
        assert_eq!(lang_of_path(Path::new("src/io.h")), None);
        assert_eq!(lang_of_path(Path::new("src/io.hpp")), None);
    }

    #[test]
    fn java_source_argv_runs_under_java() {
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/javaindex.java"),
            kind: HelperKind::JavaSource,
            source: "test".into(),
        };
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        assert_eq!(
            argv,
            vec![
                "java",
                "/opt/javaindex.java",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo"
            ]
        );
    }

    /// The args a helper of `kind` is started with when no JVM option is
    /// inherited, after the program.
    fn started_args(kind: HelperKind, path: &str) -> Vec<String> {
        let helper = ResolvedHelper {
            path: PathBuf::from(path),
            kind,
            source: "test".into(),
        };
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &[], None);
        helper_command(&argv, None, java_heap_arg(kind, None, None))
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn java_helper_starts_with_the_heap_limit_ahead_of_the_script() {
        let args = started_args(HelperKind::JavaSource, "/opt/javaindex.java");
        assert_eq!(
            args[..2],
            [JAVA_HEAP_ARG, "/opt/javaindex.java"],
            "{args:?}"
        );
        assert_eq!(
            args.iter().filter(|a| a.as_str() == JAVA_HEAP_ARG).count(),
            1,
            "{args:?}"
        );
    }

    #[test]
    fn no_other_helper_gets_the_java_heap_limit() {
        for (kind, path) in [
            (HelperKind::Executable, "/opt/goindex"),
            (HelperKind::PyScript, "/opt/pyindex.py"),
            (HelperKind::NodeScript, "/opt/tsindex.js"),
            (HelperKind::DotnetAssembly, "/opt/csindex.dll"),
        ] {
            assert_eq!(java_heap_arg(kind, None, None), None, "{kind:?}");
            let args = started_args(kind, path);
            assert!(
                !args.iter().any(|a| a.starts_with("-XX:")),
                "{kind:?}: {args:?}"
            );
        }
    }

    #[test]
    fn an_operator_heap_limit_for_java_is_left_alone() {
        for set in ["-Xmx3g", "-XX:MaxHeapSize=3g", "-XX:MaxRAMPercentage=80"] {
            let opts = format!("-Dfile.encoding=UTF-8 {set}");
            assert_eq!(
                java_heap_arg(HelperKind::JavaSource, Some(&opts), None),
                None,
                "JAVA_TOOL_OPTIONS={opts}"
            );
            assert_eq!(
                java_heap_arg(HelperKind::JavaSource, None, Some(&opts)),
                None,
                "JDK_JAVA_OPTIONS={opts}"
            );
        }
        // Options that set no heap limit do not switch it off.
        assert_eq!(
            java_heap_arg(
                HelperKind::JavaSource,
                Some("-Dfile.encoding=UTF-8"),
                Some("-XX:+UseSerialGC")
            ),
            Some(JAVA_HEAP_ARG)
        );
    }

    #[test]
    fn classify_java_source_is_a_script_but_bin_is_executable() {
        assert_eq!(
            classify_helper(Lang::Java, Path::new("/x/javaindex.java"), "test").kind,
            HelperKind::JavaSource
        );
        assert_eq!(
            classify_helper(Lang::Java, Path::new("/x/javaindex"), "test").kind,
            HelperKind::Executable
        );
    }

    #[test]
    fn lang_of_path_maps_java() {
        assert_eq!(lang_of_path(Path::new("svc/App.java")), Some(Lang::Java));
    }

    #[test]
    fn classify_typescript_js_is_a_script_but_bin_is_executable() {
        assert_eq!(
            classify_helper(Lang::TypeScript, Path::new("/x/tsindex.js"), "test").kind,
            HelperKind::NodeScript
        );
        assert_eq!(
            classify_helper(Lang::TypeScript, Path::new("/x/tsindex"), "test").kind,
            HelperKind::Executable
        );
    }

    #[test]
    fn lang_of_path_maps_ts_but_not_dts() {
        assert_eq!(
            lang_of_path(Path::new("svc/app.ts")),
            Some(Lang::TypeScript)
        );
        assert_eq!(
            lang_of_path(Path::new("svc/view.tsx")),
            Some(Lang::TypeScript)
        );
        assert_eq!(lang_of_path(Path::new("svc/types.d.ts")), None);
    }

    // Linux caps ONE argv entry at MAX_ARG_STRLEN = 128 KiB, independently of
    // ARG_MAX.
    #[test]
    fn chunk_files_keeps_every_batch_under_the_exec_limit() {
        // Realistic monorepo path lengths, well past the cap in total.
        let files: Vec<String> = (0..8000)
            .map(|i| format!("providers/amazon/tests/unit/aws/module_{i:05}/handler_impl.py"))
            .collect();
        let total: usize = files.iter().map(|f| f.len() + 1).sum();
        assert!(
            total > MAX_FILES_ARG_BYTES,
            "the fixture must actually exceed the cap ({total} bytes)"
        );

        let batches = chunk_files(&files, MAX_FILES_ARG_BYTES);
        assert!(batches.len() > 1, "an oversized list must be split");
        for b in &batches {
            let joined = b.join(",").len();
            assert!(
                joined <= MAX_FILES_ARG_BYTES,
                "batch of {joined} bytes exceeds the cap"
            );
        }
        // NOTHING may be lost or duplicated: a dropped file is a silent
        // coverage hole, which is the failure this work keeps finding.
        let flat: Vec<&String> = batches.iter().flatten().collect();
        assert_eq!(flat.len(), files.len(), "every file must survive batching");
        assert!(
            flat.iter().zip(files.iter()).all(|(a, b)| *a == b),
            "order and content must be preserved"
        );
    }

    #[test]
    fn chunk_files_handles_the_small_and_empty_cases() {
        assert!(chunk_files(&[], MAX_FILES_ARG_BYTES).is_empty());
        let one = vec!["a.go".to_string()];
        assert_eq!(chunk_files(&one, MAX_FILES_ARG_BYTES), vec![one.clone()]);
        // A single path longer than the cap is emitted ALONE rather than
        // dropped: it then fails loudly at exec with the path in the error,
        // instead of vanishing from the scan.
        let huge = vec!["x".repeat(MAX_FILES_ARG_BYTES + 10)];
        assert_eq!(chunk_files(&huge, MAX_FILES_ARG_BYTES).len(), 1);
    }

    #[test]
    fn helper_argv_appends_files_for_changed_only() {
        let helper = ResolvedHelper {
            path: PathBuf::from("/opt/goindex"),
            kind: HelperKind::Executable,
            source: "test".into(),
        };
        let changed = vec!["svc/db.go".to_string(), "svc/http.go".to_string()];
        let argv = helper_argv(&helper, Path::new("/repo"), "repo", &changed, None);
        assert_eq!(
            argv,
            vec![
                "/opt/goindex",
                "--retrieve",
                "--root",
                "/repo",
                "--name",
                "repo",
                "--files",
                "svc/db.go,svc/http.go",
            ],
            "the incremental path passes only the changed files via --files"
        );
        // The full path (no --files) is unchanged.
        assert!(!helper_argv(&helper, Path::new("/repo"), "repo", &[], None)
            .contains(&"--files".to_string()));
    }

    #[test]
    fn repo_relative_is_forward_slashed_under_root() {
        let root = Path::new("/repo");
        assert_eq!(
            repo_relative(root, Path::new("/repo/svc/db.go")),
            "svc/db.go"
        );
        assert_eq!(repo_relative(root, Path::new("/repo/main.go")), "main.go");
    }

    fn site_at(path: &str, line: u32, client: &str, method: &str) -> rvl_core::Site {
        rvl_core::Site {
            file_path: path.into(),
            line_number: line,
            client_type: client.into(),
            method: method.into(),
            ..Default::default()
        }
    }

    // the split is by the language whose retriever reads the file,
    // so it lines up with the roll-call, and only a no-spec abstain counts
    // toward the corpus lever.
    #[test]
    fn lang_coverage_splits_resolved_and_no_spec_by_file_language() {
        let fnd = |verdict, reason: &str| rvl_propagate::Finding {
            site_id: String::new(),
            verdict,
            reason: reason.into(),
        };
        let sites = vec![
            site_at("svc/a.go", 1, "http.Client", "Do"),
            site_at("app/b.py", 2, "requests", "get"),
            site_at("app/c.py", 3, "httpx", "get"),
            site_at("svc/d.go", 4, "http.Client", "Do"),
            site_at("app/e.py", 5, "redis.Redis", "get"),
            site_at("tpl/f.tmpl", 6, "x", "y"),
        ];
        let findings = vec![
            fnd(rvl_core::Verdict::Violates, "unbounded"),
            fnd(rvl_core::Verdict::Abstain, "no spec for requests.get"),
            fnd(rvl_core::Verdict::Abstain, "no spec for httpx.get"),
            fnd(rvl_core::Verdict::NotApplicable, "non-blocking"),
            fnd(rvl_core::Verdict::Abstain, "search truncated at depth 3"),
            fnd(rvl_core::Verdict::Abstain, "no spec for x.y"),
        ];
        let lc = |lang: &str, resolved, total, no_spec| render::LangCoverage {
            lang: lang.into(),
            resolved,
            total,
            no_spec,
        };
        assert_eq!(
            lang_coverage(&findings, &sites),
            vec![
                lc("Go", 2, 2, 0),
                lc("Python", 0, 3, 2),
                lc("other", 0, 1, 1)
            ]
        );
    }

    #[test]
    fn merge_keeps_two_sites_sharing_a_location() {
        // one file:line resolves to two sites with different client
        // types. A file:line-keyed merge would drop one; site_key keeps both.
        let a = site_at("svc/x.go", 306, "drive.Service", "Do");
        let b = site_at("svc/x.go", 306, "http.Client", "Do");
        let merged = merge_on_site_key(vec![a.clone()], vec![b.clone()]);
        assert_eq!(merged.len(), 2, "colliding location must not drop a site");
        // A genuine duplicate (same site_key) IS collapsed.
        let dup = merge_on_site_key(vec![a.clone()], vec![a]);
        assert_eq!(dup.len(), 1);
    }

    #[test]
    fn merge_keeps_a_call_site_and_a_protective_site_sharing_a_key() {
        // A limiter's Get is both: one site key, two kinds.
        let call = site_at("svc/x.go", 9, "github.com/ulule/limiter/v3.Limiter", "Get");
        let mut protective = call.clone();
        protective.site_kind = rvl_core::SITE_KIND_PROTECTIVE.into();
        let merged = merge_on_site_key(vec![call], vec![protective]);
        assert_eq!(
            merged.len(),
            2,
            "a protective site must not drop its call site"
        );
    }

    #[test]
    fn site_key_collision_round_trips_through_index_and_reload() {
        // Two sites at the SAME file:line, different client_type, must survive
        // put -> get -> plan_reload without collision.
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb"))
            .unwrap()
            .with_tree("tree".into());
        let f = dir.path().join("x.go");
        std::fs::write(&f, "package x\n").unwrap();
        let h = rvl_index::hash_file(&f).unwrap();
        let both = vec![
            site_at("x.go", 306, "drive.Service", "Do"),
            site_at("x.go", 306, "http.Client", "Do"),
        ];
        idx.put(&f, &h, &both).unwrap();

        let got = idx.get(&f, &h).unwrap().expect("hash matches");
        assert_eq!(got.len(), 2, "both colliding sites stored and returned");
        let keys: std::collections::HashSet<_> = got.iter().map(rvl_index::site_key).collect();
        assert_eq!(keys.len(), 2, "the two sites keep distinct site_keys");

        // The unchanged file reloads from the index (reuse), not re-retrieval.
        let plan = idx.plan_reload(std::slice::from_ref(&f));
        assert_eq!(plan.unchanged, vec![f]);
        assert!(plan.changed.is_empty());
    }

    #[test]
    fn incremental_reuses_unchanged_and_retrieves_only_changed() {
        use std::cell::Cell;
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb"))
            .unwrap()
            .with_tree("tree".into());
        let warm = dir.path().join("warm.go");
        let cold = dir.path().join("cold.go");
        std::fs::write(&warm, "package warm\n").unwrap();
        std::fs::write(&cold, "package cold\n").unwrap();
        // Pre-index warm.go so it is reused.
        idx.put(
            &warm,
            &rvl_index::hash_file(&warm).unwrap(),
            &[site_at("warm.go", 9, "p.C", "Warm")],
        )
        .unwrap();

        let calls = Cell::new(0usize);
        // Fake retriever: echoes one site per changed file, repo-relative pathed.
        let fake = |changed: &[PathBuf]| {
            calls.set(calls.get() + 1);
            let sites = changed
                .iter()
                .map(|c| site_at(&repo_relative(dir.path(), c), 1, "p.C", "Do"))
                .collect();
            Ok(RetrieveResult {
                sites,
                repo_cfg: rvl_core::RepoConfig::default(),
                degraded_note: None,
                degraded_langs: Vec::new(),
                dependencies_uninstalled: Vec::new(),
            })
        };
        let candidates = walk_source_files(dir.path());
        let scan = incremental_sites(&idx, dir.path(), &candidates, fake).unwrap();
        assert_eq!(scan.reused_files, 1);
        assert_eq!(scan.retrieved_files, 1);
        assert_eq!(scan.sites.len(), 2, "1 reused + 1 retrieved");
        assert_eq!(
            calls.get(),
            1,
            "retriever invoked once, for the changed file"
        );

        // Second pass: nothing changed, the retriever is not invoked at all.
        let calls2 = Cell::new(0usize);
        let fake2 = |changed: &[PathBuf]| {
            calls2.set(calls2.get() + 1);
            Ok(RetrieveResult {
                sites: changed
                    .iter()
                    .map(|c| site_at(&repo_relative(dir.path(), c), 1, "p.C", "Do"))
                    .collect(),
                repo_cfg: rvl_core::RepoConfig::default(),
                degraded_note: None,
                degraded_langs: Vec::new(),
                dependencies_uninstalled: Vec::new(),
            })
        };
        let scan2 = incremental_sites(&idx, dir.path(), &candidates, fake2).unwrap();
        assert_eq!(scan2.reused_files, 2, "both files now reused");
        assert_eq!(scan2.retrieved_files, 0);
        assert_eq!(calls2.get(), 0, "no helper run when nothing changed");
    }

    /// A hook scan cut by its budget reindexes in the background exactly the
    /// files it did not read: not the reused ones, and not a language whose
    /// helper did read its files.
    #[test]
    fn a_cut_hook_scan_reindexes_exactly_the_unread_files() {
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb"))
            .unwrap()
            .with_tree("tree".into());
        let warm = dir.path().join("warm.go");
        std::fs::write(&warm, "package warm\n").unwrap();
        std::fs::write(dir.path().join("cold.go"), "package cold\n").unwrap();
        std::fs::write(dir.path().join("lib.py"), "x = 1\n").unwrap();
        idx.put(&warm, &rvl_index::hash_file(&warm).unwrap(), &[])
            .unwrap();
        let candidates = walk_source_files(dir.path());
        let argv =
            |scan: &IncrementalScan| unread_reindex_argv(Path::new("repo"), &scan.unread_files);

        // The budget killed the Go helper; the Python one finished.
        let lang_cut = incremental_sites(&idx, dir.path(), &candidates, |_| {
            Ok(RetrieveResult {
                degraded_langs: vec![Lang::Go],
                ..Default::default()
            })
        })
        .unwrap();
        assert_eq!(
            argv(&lang_cut),
            vec!["index", "reindex", "repo", "--files", "cold.go", "--detach"]
        );
        assert_eq!(
            strip_detach_args(argv(&lang_cut)),
            vec!["index", "reindex", "repo", "--files", "cold.go"],
            "the child runs the reindex itself, not another detach"
        );

        // The whole retrieval was cut: every file it asked for went unread.
        std::fs::write(dir.path().join("lib.py"), "x = 2\n").unwrap();
        let cut = incremental_sites(&idx, dir.path(), &candidates, |_| {
            Ok(RetrieveResult {
                degraded_note: Some("retrieval capped by the scan budget".into()),
                ..Default::default()
            })
        })
        .unwrap();
        assert_eq!(
            argv(&cut),
            vec![
                "index",
                "reindex",
                "repo",
                "--files",
                "cold.go,lib.py",
                "--detach"
            ]
        );

        // Nothing cut: nothing to reindex.
        let read = incremental_sites(&idx, dir.path(), &candidates, |_| {
            Ok(RetrieveResult::default())
        })
        .unwrap();
        assert!(read.unread_files.is_empty(), "{:?}", read.unread_files);
    }

    /// A fake cindex for the header tests: one site per changed TU, plus
    /// the site inside `api.h` and the include edge when the TU is `a.c`.
    fn fake_c_retrieve(root: &Path, changed: &[PathBuf]) -> RetrieveResult {
        let mut rr = RetrieveResult::default();
        for c in changed {
            let rel = repo_relative(root, c);
            let includes = if rel == "a.c" {
                rr.sites.push(site_at("api.h", 2, "posix.socket", "send"));
                vec!["api.h".to_string()]
            } else {
                Vec::new()
            };
            rr.sites.push(site_at(&rel, 1, "libcurl.CURL", "perform"));
            rr.repo_cfg.tu_includes.push(rvl_core::TuIncludes {
                file: rel,
                includes,
            });
        }
        rr
    }

    /// a header edit leaves the TU's own bytes unchanged, so
    /// the hash gate alone reused a stale shard. The TU's entry records the
    /// headers it includes, and holds the sites located in them.
    #[test]
    fn a_header_edit_re_retrieves_only_the_tus_that_include_it() {
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb")).unwrap();
        std::fs::write(dir.path().join("a.c"), "#include \"api.h\"\n").unwrap();
        std::fs::write(dir.path().join("b.c"), "int b;\n").unwrap();
        std::fs::write(dir.path().join("api.h"), "int f(void);\n").unwrap();
        let candidates = walk_source_files(dir.path());
        assert_eq!(candidates.len(), 2, "a header is not a candidate itself");

        let cold = incremental_sites(&idx, dir.path(), &candidates, |changed| {
            Ok(fake_c_retrieve(dir.path(), changed))
        })
        .unwrap();
        assert_eq!(cold.retrieved_files, 2);
        assert_eq!(cold.sites.len(), 3);

        // Warm, nothing changed: no helper run, and the site inside the
        // header is still reported, out of a.c's shard.
        let warm = incremental_sites(&idx, dir.path(), &candidates, |_| {
            panic!("nothing changed, the helper must not run")
        })
        .unwrap();
        assert_eq!(warm.reused_files, 2);
        assert!(warm.sites.iter().any(|s| s.file_path == "api.h"));
        assert_eq!(warm.sites.len(), 3);

        // The header changes. Only a.c includes it, so only a.c is re-parsed.
        std::fs::write(dir.path().join("api.h"), "long f(void);\n").unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let edited = incremental_sites(&idx, dir.path(), &candidates, |changed| {
            asked.borrow_mut().extend(
                changed
                    .iter()
                    .map(|c| repo_relative(dir.path(), c))
                    .collect::<Vec<_>>(),
            );
            Ok(fake_c_retrieve(dir.path(), changed))
        })
        .unwrap();
        assert_eq!(*asked.borrow(), vec!["a.c".to_string()]);
        assert_eq!(edited.reused_files, 1);
        assert_eq!(edited.sites.len(), 3);
    }

    /// A stored Java construction fact whose `timeout_via` names a changed
    /// file was read from that file as it was: the hook does not narrow on
    /// it. The same fact naming an unchanged file is trusted.
    #[test]
    fn a_stored_java_fact_naming_a_changed_file_is_not_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let src = root.join("src/main/java/net/marrowby");
        std::fs::create_dir_all(&src).unwrap();
        for name in ["Spool.java", "Reel.java", "Bobbin.java"] {
            std::fs::write(src.join(name), "package net.marrowby;\n").unwrap();
        }
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb")).unwrap();
        let fact = |via: &str| rvl_core::ConfigFact {
            type_name: "net.marrowby.Winder".into(),
            fields: vec!["readTimeout".into()],
            timeout_via: vec![rvl_core::Snippet {
                file: format!("src/main/java/net/marrowby/{via}"),
                line: 3,
                symbol: "pace".into(),
                ..Default::default()
            }],
            file: "src/main/java/net/marrowby/Spool.java".into(),
            line: 2,
            ..Default::default()
        };
        let put = |name: &str, facts: &[rvl_core::ConfigFact]| {
            let f = src.join(name);
            idx.put_with_deps(&f, &rvl_index::hash_file(&f).unwrap(), &[], &[], facts)
                .unwrap();
        };
        put("Reel.java", &[]);
        let bobbin = vec![src.join("Bobbin.java")];

        put("Spool.java", &[fact("Reel.java")]);
        let trusted = indexed_facts(&idx, &root, &bobbin, Lang::Java).unwrap();
        assert_eq!(trusted, Some(vec![fact("Reel.java")]));

        put("Spool.java", &[fact("Bobbin.java")]);
        let stale = indexed_facts(&idx, &root, &bobbin, Lang::Java).unwrap();
        assert_eq!(stale, None, "the fact names the changed file");
    }

    /// cindex says which translation units parsed with errors.
    /// The warm path reused such a unit's entry as a clean zero on every
    /// later pass. The count is repository-wide: the cold pass reads it off
    /// the helper's record, the warm pass off the entries it reuses.
    #[test]
    fn an_incomplete_parse_is_counted_on_the_cold_and_the_warm_pass() {
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb")).unwrap();
        std::fs::write(dir.path().join("broken.c"), "#include <gone.h>\n").unwrap();
        std::fs::write(dir.path().join("clean.c"), "int b;\n").unwrap();
        let candidates = walk_source_files(dir.path());
        let incomplete = |scan: &IncrementalScan| -> Vec<(String, usize)> {
            scan.parse_incomplete
                .iter()
                .map(|p| (p.lang.clone(), p.count))
                .collect()
        };
        // The fake cindex: `broken.c` parses with errors, whatever its content.
        let retrieve = |changed: &[PathBuf]| {
            let mut rr = fake_c_retrieve(dir.path(), changed);
            rr.repo_cfg.parse_incomplete_paths = changed
                .iter()
                .map(|c| repo_relative(dir.path(), c))
                .filter(|rel| rel == "broken.c")
                .collect();
            Ok(rr)
        };

        let cold = incremental_sites(&idx, dir.path(), &candidates, retrieve).unwrap();
        assert_eq!(cold.retrieved_files, 2);
        assert_eq!(incomplete(&cold), vec![("C/C++".to_string(), 1)]);

        // Warm, nothing changed: no helper run, and the reused entry still
        // says its parse was incomplete.
        let warm = incremental_sites(&idx, dir.path(), &candidates, |_| {
            panic!("nothing changed, the helper must not run")
        })
        .unwrap();
        assert_eq!(warm.reused_files, 2);
        assert_eq!(incomplete(&warm), vec![("C/C++".to_string(), 1)]);

        // Only the clean file changes: one reused incomplete entry, counted
        // beside a re-parse that reports none.
        std::fs::write(dir.path().join("clean.c"), "long b;\n").unwrap();
        let mixed = incremental_sites(&idx, dir.path(), &candidates, retrieve).unwrap();
        assert_eq!((mixed.reused_files, mixed.retrieved_files), (1, 1));
        assert_eq!(incomplete(&mixed), vec![("C/C++".to_string(), 1)]);

        // The broken file is edited and now parses cleanly: the flag clears.
        std::fs::write(dir.path().join("broken.c"), "int a;\n").unwrap();
        let fixed = incremental_sites(&idx, dir.path(), &candidates, |changed| {
            Ok(fake_c_retrieve(dir.path(), changed))
        })
        .unwrap();
        assert!(incomplete(&fixed).is_empty(), "{:?}", incomplete(&fixed));
        let settled = incremental_sites(&idx, dir.path(), &candidates, |_| {
            panic!("nothing changed, the helper must not run")
        })
        .unwrap();
        assert!(incomplete(&settled).is_empty());
    }

    /// `index reindex --files` is what the background warm runs. A header in
    /// that list maps to the TUs the index knows include it.
    #[test]
    fn a_header_in_the_reindex_list_brings_in_the_tus_that_include_it() {
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb")).unwrap();
        let a = dir.path().join("a.c");
        let b = dir.path().join("b.c");
        let header = dir.path().join("api.h");
        for f in [&a, &b, &header] {
            std::fs::write(f, "x\n").unwrap();
        }
        idx.put_with_deps(
            &a,
            &rvl_index::hash_file(&a).unwrap(),
            &[],
            std::slice::from_ref(&header),
            &[],
        )
        .unwrap();
        idx.put(&b, &rvl_index::hash_file(&b).unwrap(), &[])
            .unwrap();

        let got = with_header_dependents(&idx, vec![header.clone()]).unwrap();
        assert_eq!(got, vec![header.clone(), a.canonicalize().unwrap()]);
        // A source file brings in nothing, and nothing is listed twice.
        let got = with_header_dependents(&idx, vec![a.canonicalize().unwrap(), header]).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(
            with_header_dependents(&idx, vec![b.clone()]).unwrap(),
            vec![b]
        );
    }

    /// A change-scoped pass hash-gates only the change: the walked sources in
    /// the changed set, and for a changed header the TUs that include it, or
    /// every TU when the index knows no includer yet.
    #[test]
    fn a_scoped_pass_gates_only_the_changed_files_and_a_headers_tus() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let idx = rvl_index::PacketIndex::open(&root.join("packets.redb")).unwrap();
        let (a, b, go) = (root.join("a.c"), root.join("b.c"), root.join("m.go"));
        let (known, unknown) = (root.join("api.h"), root.join("new.h"));
        for f in [&a, &b, &go, &known, &unknown] {
            std::fs::write(f, "x\n").unwrap();
        }
        idx.put_with_deps(
            &a,
            &rvl_index::hash_file(&a).unwrap(),
            &[],
            std::slice::from_ref(&known),
            &[],
        )
        .unwrap();
        let walked = walk_source_files(&root);
        let scope =
            |files: &[&str]| changed_set(&files.iter().map(|f| f.to_string()).collect::<Vec<_>>());

        let got = scoped_candidates(&idx, &root, walked.clone(), &scope(&["m.go"])).unwrap();
        assert_eq!(
            got,
            vec![go.clone()],
            "the stale C files are not the change"
        );
        let got = scoped_candidates(&idx, &root, walked.clone(), &scope(&["api.h"])).unwrap();
        assert_eq!(
            got,
            vec![a.clone()],
            "a known header brings in its TUs only"
        );
        let got = scoped_candidates(&idx, &root, walked, &scope(&["new.h"])).unwrap();
        assert_eq!(
            got,
            vec![a, b],
            "an unknown header keeps every TU a candidate"
        );
    }

    /// An unscoped warm pass asks the retriever for every stale file; only
    /// `--changed-only` narrows the request to the change. Pinned on the
    /// request itself, so no wall clock decides whether it holds.
    #[test]
    fn an_unscoped_pass_asks_for_every_stale_file_and_a_scoped_one_for_the_change() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        for i in 0..5 {
            let pkg = root.join(format!("pkg{i}"));
            std::fs::create_dir_all(&pkg).unwrap();
            std::fs::write(pkg.join("f.go"), format!("package pkg{i}\n")).unwrap();
        }
        let root = root.canonicalize().unwrap();
        let walked = walk_source_files(&root);
        let resolved: anyhow::Result<changed::ChangedSet> = Ok(changed::ChangedSet {
            files: vec!["pkg0/f.go".to_string()],
            source: "test".to_string(),
            dirty: Vec::new(),
            base: changed::Base::Unknown,
        });
        // A fresh index per pass, so every walked file is stale in each.
        let requested = |changed_only: bool| {
            let idx =
                rvl_index::PacketIndex::open(&dir.path().join(format!("{changed_only}.redb")))
                    .unwrap();
            let scope = retrieval_scope(&resolved, changed_only);
            let candidates = pass_candidates(&idx, &root, walked.clone(), scope.as_ref()).unwrap();
            let asked = std::cell::RefCell::new(Vec::new());
            incremental_sites(&idx, &root, &candidates, |changed| {
                asked
                    .borrow_mut()
                    .extend(changed.iter().map(|c| repo_relative(&root, c)));
                Ok(RetrieveResult::default())
            })
            .unwrap();
            let mut asked = asked.into_inner();
            asked.sort();
            asked
        };

        let all: Vec<String> = (0..5).map(|i| format!("pkg{i}/f.go")).collect();
        assert_eq!(
            requested(false),
            all,
            "an unscoped pass asks for the stale baseline"
        );
        assert_eq!(
            requested(true),
            vec!["pkg0/f.go".to_string()],
            "--changed-only asks for the change"
        );
    }

    /// One language's record becomes one line, named for the lane, and a
    /// fully installed tree becomes none. Batches restating the
    /// same workspaces are counted once.
    #[test]
    fn a_language_names_its_uninstalled_dependency_trees_once() {
        let rec = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"dependency_trees_uninstalled":2,"dependency_trees_uninstalled_paths":["backend","frontend"]}"#;
        let cfg = rvl_core::parse_stream(&format!("{rec}\n{rec}\n")).1;
        assert_eq!(
            dependencies_uninstalled_of("TypeScript", &cfg),
            vec![render::DependenciesUninstalled {
                lang: "TypeScript".to_string(),
                count: 2,
            }]
        );
        assert!(
            dependencies_uninstalled_of("Go", &rvl_core::RepoConfig::default()).is_empty(),
            "an installed tree prints nothing"
        );
    }

    /// The warm path carries what its helpers said to COVERAGE too: a hook
    /// scan that re-parsed TypeScript against an uninstalled tree must not
    /// report it the way a fully resolved one reads.
    #[test]
    fn a_warm_pass_carries_the_uninstalled_dependency_state_its_helpers_reported() {
        let dir = tempfile::tempdir().unwrap();
        let idx = rvl_index::PacketIndex::open(&dir.path().join("packets.redb")).unwrap();
        std::fs::write(dir.path().join("app.ts"), "export const a = 1;\n").unwrap();
        let reported = vec![render::DependenciesUninstalled {
            lang: "TypeScript".to_string(),
            count: 1,
        }];
        let fake = |_: &[PathBuf]| {
            Ok(RetrieveResult {
                dependencies_uninstalled: reported.clone(),
                ..Default::default()
            })
        };
        let candidates = walk_source_files(dir.path());
        let scan = incremental_sites(&idx, dir.path(), &candidates, fake).unwrap();
        assert_eq!(scan.dependencies_uninstalled, reported);
    }

    #[test]
    fn budget_timeout_fails_open_but_strict_fails_closed() {
        let cap = Some(budget::Cause::ScanBudget(std::time::Duration::from_secs(
            10,
        )));
        // Fail-open: a timeout degrades to the reused portion with a note
        // that names the limit.
        let open = resolve_budgeted(Budgeted::TimedOut, false, 3, cap).unwrap();
        assert!(open.sites.is_empty());
        let note = open.degraded_note.expect("degradation must be explained");
        assert!(note.contains("scan budget of 10s"), "{note}");
        // --strict: a timeout is an error naming the budget.
        let err = resolve_budgeted(Budgeted::TimedOut, true, 3, cap).unwrap_err();
        assert!(err.to_string().to_lowercase().contains("budget"));
    }

    #[test]
    fn budget_retriever_error_fails_open_but_strict_propagates() {
        let cap = Some(budget::Cause::ScanBudget(std::time::Duration::from_secs(
            10,
        )));
        let mk = || Budgeted::Failed(anyhow::anyhow!("helper missing"));
        // Fail-open: an error degrades, keeping the scan alive.
        let open = resolve_budgeted(mk(), false, 1, cap).unwrap();
        assert!(open.sites.is_empty());
        assert!(open.degraded_note.unwrap().contains("helper missing"));
        // --strict: the error propagates.
        let err = resolve_budgeted(mk(), true, 1, cap).unwrap_err();
        assert!(err.to_string().contains("helper missing"));
    }

    #[test]
    fn run_with_budget_returns_done_and_times_out() {
        // Fast closure completes.
        match run_with_budget(std::time::Duration::from_secs(5), || Ok(7u32)) {
            Budgeted::Done(v) => assert_eq!(v, 7),
            _ => panic!("a fast closure must complete within the cap"),
        }
        // Slow closure trips the (tiny, injected) cap.
        let slow = run_with_budget(std::time::Duration::from_millis(10), || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            Ok(0u32)
        });
        assert!(matches!(slow, Budgeted::TimedOut), "the wall cap must fire");
    }

    #[cfg(unix)]
    #[test]
    fn a_budget_cut_leaves_no_helper_running_when_retrieval_returns() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("pid");
        let script = format!("echo $$ > {}; exec sleep 60", pidfile.display());
        // No deadline of its own: only the budget's cancel can stop it.
        let cut = run_with_budget(std::time::Duration::from_secs(2), move || {
            let mut cmd = std::process::Command::new("sh");
            cmd.arg("-c").arg(&script);
            child::run(&mut cmd, None)?;
            Ok(())
        });
        assert!(matches!(cut, Budgeted::TimedOut), "the budget must cut it");
        let leader: i32 = std::fs::read_to_string(&pidfile)
            .expect("the helper started within the budget")
            .trim()
            .parse()
            .unwrap();
        // The group's leader is reaped, so its group is gone: no wait here.
        // SAFETY: plain syscalls; signal 0 only checks.
        let (leader_alive, group_alive) =
            unsafe { (libc::kill(leader, 0) == 0, libc::killpg(leader, 0) == 0) };
        assert!(!leader_alive, "the helper {leader} outlived the cut");
        assert!(!group_alive, "the helper's group {leader} outlived the cut");
    }

    #[test]
    fn classify_python_py_is_a_script_but_bin_is_executable() {
        assert_eq!(
            classify_helper(Lang::Python, Path::new("/x/pyindex.py"), "test").kind,
            HelperKind::PyScript
        );
        assert_eq!(
            classify_helper(Lang::Python, Path::new("/x/pyindex"), "test").kind,
            HelperKind::Executable
        );
        assert_eq!(
            classify_helper(Lang::Go, Path::new("/x/goindex"), "test").kind,
            HelperKind::Executable
        );
    }

    // Decided: do not bundle the helpers, probe for them and
    // error out when one is NEEDED and absent. A gate that cannot read a
    // language the repo contains must not report "commit clean" -- that is a
    // clean bill of health over a language nobody looked at, the failure this
    // work has found repeatedly.
    #[test]
    fn the_escape_hatch_is_explicit_and_opt_in() {
        let _guard = env_lock();
        std::env::remove_var("RVL_ALLOW_MISSING_HELPERS");
        assert!(!allow_missing_helpers(), "silence must NOT permit a gap");
        for v in ["1", "true"] {
            std::env::set_var("RVL_ALLOW_MISSING_HELPERS", v);
            assert!(allow_missing_helpers(), "{v} should opt in");
        }
        // Anything else is not consent: a typo must fail closed, not open.
        for v in ["0", "false", "yes", ""] {
            std::env::set_var("RVL_ALLOW_MISSING_HELPERS", v);
            assert!(!allow_missing_helpers(), "{v:?} must not opt in");
        }
        std::env::remove_var("RVL_ALLOW_MISSING_HELPERS");
    }

    // A repository of pure infrastructure needs NO helper, so there is nothing
    // to error about. This used to bail with "no supported source files",
    // making a terraform- or workflows-only repo unscannable -- a shape the
    // product meets constantly, and the same principle as an earlier change at a
    // third location.
    #[test]
    fn a_repo_with_no_source_still_scans_its_config() {
        let dir = tempfile::tempdir().unwrap();
        let wf = dir.path().join(".github/workflows");
        std::fs::create_dir_all(&wf).unwrap();
        std::fs::write(
            wf.join("a.yml"),
            "on: [push]\njobs:\n  b:\n    runs-on: x\n",
        )
        .unwrap();
        assert!(
            detect_languages(dir.path()).is_empty(),
            "the fixture must genuinely have no source"
        );
        let stream = resolve_packet_stream(
            None,
            dir.path(),
            false,
            false,
            false,
            &budget::Limits::none(),
        )
        .expect("no language is not an error: nothing was needed");
        assert!(stream.text.is_empty());
        assert!(
            stream.total_failure.is_none(),
            "nothing failed -- there was nothing to run"
        );
    }

    // the SAME principle on the incremental path, which is the
    // one `hook install` writes into .git/hooks. It used to bail here, so
    // every commit in a docs/terraform/shell repo failed with a scanner error.
    #[test]
    fn an_incremental_pass_over_a_repo_with_no_source_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("README.md"), "# docs\n").unwrap();
        std::fs::write(repo.join("config.yml"), "a: 1\n").unwrap();
        assert!(
            walk_source_files(&repo).is_empty(),
            "the fixture must genuinely have no candidate source"
        );

        let scan = incremental_scan_pass(
            &dir.path().join("index"),
            &dir.path().join("cache"),
            &repo,
            false,
            &budget::Limits::none(),
            None,
            false,
            &indicatif::ProgressBar::hidden(),
        )
        .expect("no supported source is not an error: nothing was needed");
        assert!(scan.sites.is_empty());
        assert!(
            scan.no_supported_sources,
            "the caller needs the flag to EXPLAIN the empty scope"
        );
        assert!(
            scan.degraded_note.is_none() && scan.lang_degraded.is_empty(),
            "nothing degraded -- there was nothing to run"
        );
        // and the policy must leave it alone. "Nothing to scan"
        // is not "could not scan", so this pass keeps its clean verdict.
        let mut scan = scan;
        apply_retrieval_policy(&mut scan, 0, false).expect("nothing degraded, nothing to say");
        assert!(
            scan.degraded_note.is_none(),
            "a source-free repo must not be told its scan was incomplete"
        );
    }

    // --- an earlier change: the warm path applies the retrieval policy too ---

    /// A warm pass that retrieved nothing, carrying exactly the degradations
    /// under test.
    fn warm_scan(lang_degraded: Vec<LangDegradation>) -> IncrementalScan {
        IncrementalScan {
            sites: Vec::new(),
            repo_cfg: rvl_core::RepoConfig::default(),
            reused_files: 0,
            retrieved_files: 0,
            degraded_note: None,
            reparsed_files: Vec::new(),
            lang_degraded,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            no_supported_sources: false,
            unread_files: Vec::new(),
            generated_skipped: 0,
            indexed_langs: Default::default(),
            narrowed_read: Vec::new(),
        }
    }

    fn missing_python() -> LangDegradation {
        LangDegradation {
            lang: Lang::Python,
            kind: DegradeKind::NotInstalled,
            reason: "`python3` is not installed, so pyindex.py cannot run".into(),
        }
    }

    fn failed_python() -> LangDegradation {
        LangDegradation {
            lang: Lang::Python,
            kind: DegradeKind::Failed,
            reason: "exit status: 1: pyindex.py: unexpected end of stream".into(),
        }
    }

    // THE CASE. Every language the pass tried failed, so no call site was
    // read; the footer used to render "0 advisory - commit clean" over it.
    #[test]
    fn a_warm_pass_whose_every_language_degraded_is_marked_incomplete() {
        let mut scan = warm_scan(vec![failed_python()]);
        apply_retrieval_policy(&mut scan, 1, false).expect("fail-open: this must not error");
        let note = scan
            .degraded_note
            .expect("the pass scanned nothing and must say so");
        assert!(
            note.contains("every detected language failed to retrieve"),
            "the warm path must reach the SAME verdict the full path renders: {note}"
        );
        assert!(
            note.contains("pyindex.py"),
            "and must name what failed: {note}"
        );
    }

    // A helper or toolchain that is not installed is not a failure, for any
    // language: a pass whose only unread languages are missing a tool is not
    // an incomplete scan. A failure beside one still decides.
    #[test]
    fn a_pass_whose_only_gaps_are_missing_tools_is_not_incomplete() {
        let missing_csharp = LangDegradation {
            lang: Lang::CSharp,
            kind: DegradeKind::NotInstalled,
            reason: "csindex is not installed".into(),
        };
        for only in [
            vec![missing_csharp.clone()],
            vec![missing_python()],
            vec![missing_csharp.clone(), missing_python()],
        ] {
            let n = only.len();
            let mut scan = warm_scan(only);
            apply_retrieval_policy(&mut scan, n, false).expect("fail-open");
            assert!(scan.degraded_note.is_none(), "{:?}", scan.degraded_note);
        }

        let mut scan = warm_scan(vec![missing_csharp.clone(), failed_python()]);
        apply_retrieval_policy(&mut scan, 2, false).expect("fail-open");
        assert!(
            scan.degraded_note
                .is_some_and(|n| n.contains("every detected language failed")),
            "the failure decides the verdict"
        );

        let mut scan = warm_scan(vec![missing_csharp]);
        assert!(
            apply_retrieval_policy(&mut scan, 1, true).is_err(),
            "--strict still fails"
        );
    }

    // A full scan is refused as a setup failure only when every production
    // language went unread for want of an install.
    #[test]
    fn only_a_full_scan_that_reads_nothing_for_want_of_an_install_is_refused() {
        let why = unreadable_repo_refusal(&[Lang::Python], &[missing_python()])
            .expect("nothing could be read");
        assert!(
            why.contains("setup problem") && why.contains("python3"),
            "{why}"
        );
        // Another language was read.
        assert!(unreadable_repo_refusal(&[Lang::Python, Lang::Go], &[missing_python()]).is_none());
        // Installed and broken: the verdict reports it.
        assert!(unreadable_repo_refusal(&[Lang::Python], &[failed_python()]).is_none());
        // No production language: nothing to refuse over.
        assert!(unreadable_repo_refusal(&[], &[missing_python()]).is_none());
    }

    // Fail-OPEN PER LANGUAGE is the documented default: one language of three
    // is a normal report, not an incomplete scan. The reader still learns the
    // language was skipped -- that is the per-language COVERAGE line, which is
    // rendered from `lang_degraded` independently of this note.
    #[test]
    fn one_language_of_three_degrading_is_not_an_incomplete_scan() {
        let mut scan = warm_scan(vec![missing_python()]);
        apply_retrieval_policy(&mut scan, 3, false).expect("fail-open per language");
        assert!(
            scan.degraded_note.is_none(),
            "two of three languages were scanned; calling that incomplete is a false alarm"
        );
        assert_eq!(
            scan.lang_degraded.len(),
            1,
            "the skipped language stays reportable"
        );
    }

    // --strict was bypassed by the same gap: CI asked for a whole answer or
    // none and was getting a partial one silently.
    #[test]
    fn strict_still_fails_closed_on_the_warm_path() {
        for attempted in [1usize, 3] {
            let mut scan = warm_scan(vec![missing_python()]);
            let err = apply_retrieval_policy(&mut scan, attempted, true)
                .expect_err("--strict refuses a partial answer");
            assert!(
                format!("{err:#}").contains("--strict"),
                "the error must name the flag that caused it: {err:#}"
            );
        }
    }

    // The wall budget and a dead retriever are independent facts about one
    // pass, so neither may overwrite the other's sentence.
    #[test]
    fn a_budget_degradation_and_a_total_retrieval_failure_are_both_reported() {
        let mut scan = warm_scan(vec![failed_python()]);
        scan.degraded_note = Some("retrieval capped at 10s".into());
        apply_retrieval_policy(&mut scan, 1, false).unwrap();
        let note = scan.degraded_note.unwrap();
        assert!(note.contains("retrieval capped at 10s"), "{note}");
        assert!(note.contains("every detected language failed"), "{note}");
    }

    // The denominator is the DELTA, not the repository: files that did not
    // change were served from a current index entry, which
    // is a real scan and must not be counted as a language that failed.
    #[test]
    fn the_attempted_language_count_comes_from_the_changed_files() {
        let files = vec![
            PathBuf::from("/r/a.py"),
            PathBuf::from("/r/b.py"),
            PathBuf::from("/r/c.go"),
            PathBuf::from("/r/README.md"),
        ];
        let langs = langs_of_paths(&files);
        assert_eq!(langs.len(), 2, "two languages, four files: {langs:?}");
        assert!(langs.contains(&Lang::Python) && langs.contains(&Lang::Go));
        assert!(
            langs_of_paths(&[PathBuf::from("/r/README.md")]).is_empty(),
            "a docs-only delta asks no helper anything"
        );
    }

    // The other side of that coin. An unreadable root walks to the identical
    // empty candidate set, and `walk_source_files` swallows the `read_dir`
    // error by design, so without this check the fix above would turn a
    // scanner that never looked into a clean bill of health.
    #[test]
    fn an_unreadable_root_is_still_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(
            ensure_scannable_root(&dir.path().join("nope")).is_err(),
            "a target that does not exist cannot be scanned"
        );
        let file = dir.path().join("a.txt");
        std::fs::write(&file, "x").unwrap();
        assert!(
            ensure_scannable_root(&file).is_err(),
            "a file is not a repository root"
        );
        assert!(
            ensure_scannable_root(dir.path()).is_ok(),
            "an ordinary readable directory is fine"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let locked = dir.path().join("locked");
            std::fs::create_dir_all(&locked).unwrap();
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
            // Running as root defeats the permission bit; skip rather than
            // assert something the environment cannot produce.
            if std::fs::read_dir(&locked).is_err() {
                assert!(
                    ensure_scannable_root(&locked).is_err(),
                    "a directory that cannot be opened is not an empty repo"
                );
            }
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn resolve_helper_env_override_wins() {
        let _guard = env_lock();
        let dir = tempfile::tempdir().unwrap();
        let fake = dir.path().join("my-goindex");
        touch(&fake);
        std::env::set_var("RVL_GOINDEX", &fake);
        let resolved = resolve_helper(Lang::Go);
        std::env::remove_var("RVL_GOINDEX");
        let resolved = resolved.expect("env override must resolve");
        assert_eq!(resolved.path, fake);
        assert_eq!(resolved.kind, HelperKind::Executable);
    }

    #[test]
    fn resolve_helper_env_override_missing_file_errors() {
        let _guard = env_lock();
        std::env::set_var("RVL_GOINDEX", "/definitely/not/here/goindex");
        let resolved = resolve_helper(Lang::Go);
        std::env::remove_var("RVL_GOINDEX");
        assert!(resolved.is_err(), "a missing override path must error");
    }

    #[test]
    fn embedded_scripts_cover_exactly_the_platform_independent_helpers() {
        // The split is the whole packaging decision: text is
        // carried, native code is shipped in the archive, and Roslyn is
        // neither. A helper silently changing sides here is a helper that
        // stops arriving on a fresh install.
        for lang in [Lang::Python, Lang::TypeScript, Lang::Java] {
            assert!(
                embedded_for(lang).is_some(),
                "{lang} is a scripted retriever and must be carried in the binary"
            );
        }
        for lang in [Lang::Go, Lang::Rust, Lang::CCpp, Lang::CSharp] {
            assert!(
                embedded_for(lang).is_none(),
                "{lang}'s helper is native and must ship in the archive, not be embedded"
            );
        }
    }

    #[test]
    fn packaged_lookup_covers_the_homebrew_pkgshare_dir() {
        // Homebrew's generated formula `bin.install`s the archive's EXECUTABLES
        // and files everything else under <prefix>/share/<app>. goindex rides
        // the archive as a non-cargo file, so without this dir a brew install
        // would carry it and never find it.
        let dirs = packaged_helper_dirs(Path::new("/opt/homebrew/Cellar/rvl/1.0/bin"));
        assert!(dirs.contains(&PathBuf::from("/opt/homebrew/Cellar/rvl/1.0/bin")));
        assert!(dirs.contains(&PathBuf::from("/opt/homebrew/Cellar/rvl/1.0/share/rvl")));
    }

    #[test]
    fn missing_helper_hints_name_a_command_to_run() {
        // "Install the helper" is the message this change exists to delete: a
        // reader who hits a missing retriever must get the specific install.
        for lang in [
            Lang::Go,
            Lang::Python,
            Lang::Rust,
            Lang::TypeScript,
            Lang::CSharp,
            Lang::Java,
            Lang::CCpp,
        ] {
            let hint = missing_helper_hint(lang);
            assert!(
                hint.contains('`') || hint.contains(lang.env_override()),
                "{lang}'s hint must name a command or the override var: {hint}"
            );
        }
        let cs = missing_helper_hint(Lang::CSharp);
        assert!(
            cs.contains("dotnet build helpers/csindex -c Release -o ~/.revelara/helpers/csindex"),
            "csindex is the one helper we deliberately do not ship, so its hint must be the \
             most specific of all: {cs}"
        );
    }

    #[test]
    fn no_install_hint_asks_for_a_follow_up_env_var() {
        // The inconsistency this guards against: naming a canonical location
        // AND requiring an override that points at that same location. Every
        // command in a hint must write somewhere resolution already searches,
        // so the install is the whole fix.
        for lang in [Lang::Go, Lang::Rust, Lang::CSharp, Lang::CCpp] {
            let hint = missing_helper_hint(lang);
            assert!(
                !hint.contains(lang.env_override()),
                "{lang}'s hint names a canonical path, so it must not also demand \
                 {}: {hint}",
                lang.env_override()
            );
            assert!(
                hint.contains("~/.revelara/helpers/"),
                "{lang}'s hint must install into a directory resolution searches: {hint}"
            );
        }
    }

    #[test]
    fn the_canonical_helper_dirs_accept_both_build_output_shapes() {
        let _guard = env_lock();
        let dir = tempfile::tempdir().unwrap();
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);
        std::env::set_var("HOME", dir.path());
        let dirs = embedded_helpers::install_dirs("csindex");
        std::env::remove_var("HOME");
        let helpers = dir.path().join(".revelara").join("helpers");
        assert!(
            dirs.contains(&helpers.join("csindex")),
            "`dotnet build -o DIR` writes a directory of assemblies: {dirs:?}"
        );
        assert!(
            dirs.contains(&helpers),
            "`go build -o FILE` writes one file into the flat root: {dirs:?}"
        );
    }

    #[test]
    fn a_helper_in_the_canonical_dir_is_found_and_the_env_override_still_wins() {
        let _guard = env_lock();
        let dir = tempfile::tempdir().unwrap();
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);
        std::env::set_var("HOME", dir.path());
        let canonical = dir.path().join(".revelara").join("helpers").join("csindex");
        std::fs::create_dir_all(&canonical).unwrap();
        let dll = canonical.join("csindex.dll");
        touch(&dll);

        let found = resolve_helper(Lang::CSharp).expect("the canonical dir must be searched");
        assert_eq!(found.path, dll);
        assert_eq!(found.kind, HelperKind::DotnetAssembly);
        assert_eq!(
            found.source, "installed",
            "the roll-call must say the user installed this one, not that we shipped it"
        );

        // An explicit override still outranks it: an operator debugging a
        // patched retriever must not be silently served the canonical copy.
        let other = dir.path().join("patched-csindex.dll");
        touch(&other);
        std::env::set_var("RVL_CSINDEX", &other);
        let overridden = resolve_helper(Lang::CSharp);
        std::env::remove_var("RVL_CSINDEX");
        std::env::remove_var("HOME");
        let overridden = overridden.expect("env override must resolve");
        assert_eq!(overridden.path, other);
        assert_eq!(overridden.source, "env:RVL_CSINDEX");
    }

    #[test]
    fn node_path_points_at_the_scanned_repo_and_keeps_any_existing_entries() {
        let _guard = env_lock();
        // An empty helper dir, so a compiler installed on this machine
        // cannot join the expected NODE_PATH.
        let helpers = tempfile::tempdir().unwrap();
        std::env::set_var(embedded_helpers::HELPER_DIR_ENV, helpers.path());
        std::env::remove_var("NODE_PATH");
        let root = Path::new("/work/api");
        assert_eq!(
            node_path_for(root),
            std::ffi::OsString::from("/work/api/node_modules"),
            "a node helper must be able to load the SCANNED project's typescript"
        );

        std::env::set_var("NODE_PATH", "/opt/mods");
        let combined = node_path_for(root);
        std::env::remove_var("NODE_PATH");
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);
        let parts: Vec<PathBuf> = std::env::split_paths(&combined).collect();
        assert_eq!(
            parts,
            vec![
                PathBuf::from("/opt/mods"),
                PathBuf::from("/work/api/node_modules")
            ],
            "an operator's own NODE_PATH is preserved, and searched first"
        );
    }

    /// A monorepo's TypeScript project usually sits in a subdirectory with its
    /// own `node_modules`; the helper must be able to load THAT compiler. A
    /// `tsconfig.json` inside a dependency is not a project of this repo.
    #[test]
    fn node_path_reaches_a_typescript_project_in_a_subdirectory() {
        let _guard = env_lock();
        let repo = tempfile::tempdir().unwrap();
        let helpers = tempfile::tempdir().unwrap();
        let root = repo.path();
        let frontend = root.join("frontend");
        std::fs::create_dir_all(frontend.join("node_modules").join("typescript")).unwrap();
        touch(&frontend.join("tsconfig.json"));
        touch(
            &frontend
                .join("node_modules")
                .join("typescript")
                .join("package.json"),
        );
        let dep = root.join("node_modules").join("dep");
        std::fs::create_dir_all(dep.join("node_modules")).unwrap();
        touch(&dep.join("tsconfig.json"));
        std::env::set_var(embedded_helpers::HELPER_DIR_ENV, helpers.path());
        std::env::set_var("NODE_PATH", "/opt/mods");
        let combined = node_path_for(root);
        std::env::remove_var("NODE_PATH");
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);
        let parts: Vec<PathBuf> = std::env::split_paths(&combined).collect();
        assert_eq!(
            parts,
            vec![
                PathBuf::from("/opt/mods"),
                root.join("node_modules"),
                frontend.join("node_modules"),
            ],
            "the operator's NODE_PATH first, then the root, then the subdirectory project"
        );
    }

    #[test]
    fn typescript_major_reads_the_first_number_of_the_pin() {
        assert_eq!(typescript_major("^5.9.3"), "5");
        assert_eq!(typescript_major(">=6.0.0"), "6");
        assert_eq!(typescript_major("~10.1"), "10");
    }

    /// The compiler rvl tells a user to install must survive an upgrade: the
    /// directory names the TypeScript major, never the rvl version, so every
    /// release's versioned helper dir shares it. The install command and
    /// NODE_PATH must name the same directory.
    #[test]
    fn the_typescript_install_dir_is_shared_across_rvl_versions() {
        let _guard = env_lock();
        let home = tempfile::tempdir().unwrap();
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);
        std::env::remove_var("NODE_PATH");
        std::env::set_var("HOME", home.path());
        let dir = typescript_install_dir().expect("HOME is set");
        let versioned = embedded_helpers::cache_root().expect("HOME is set");
        let helpers = home.path().join(".revelara").join("helpers");
        let major = typescript_major(&doctor::ts_requirement());
        assert_eq!(dir, helpers.join(format!("typescript-{major}")));
        // Two releases extract to two version dirs; both reach the same one.
        for version in ["1.16.0", "1.17.0"] {
            let other = helpers.join(version);
            assert_eq!(other.parent(), dir.parent(), "{version}");
            assert_ne!(other, dir);
        }
        assert_eq!(versioned.parent(), dir.parent());
        assert!(!dir.starts_with(&versioned));

        let command = typescript_install_command(&dir);
        assert!(
            command.contains(&format!("--prefix {} ", dir.display())),
            "{command}"
        );
        assert!(
            command.ends_with(&format!("\"typescript@{}\"", doctor::ts_requirement())),
            "the supported range is unchanged: {command}"
        );

        std::fs::create_dir_all(dir.join("node_modules").join("typescript")).unwrap();
        let repo = tempfile::tempdir().unwrap();
        let parts: Vec<PathBuf> = std::env::split_paths(&node_path_for(repo.path())).collect();
        std::env::remove_var("HOME");
        assert_eq!(
            parts,
            vec![repo.path().join("node_modules"), dir.join("node_modules")],
            "the installed compiler is on NODE_PATH, after the project's own"
        );
    }

    /// End to end through the real helper: tsindex loads the subdirectory
    /// project's compiler, and when that compiler is unusable the command it
    /// prints installs into the shared directory, not its versioned one.
    #[test]
    fn tsindex_loads_a_subdirectory_compiler_and_prints_the_shared_install_dir() {
        if find_on_path("node").is_none() {
            rvl_testgate::skip(
                "tsindex_loads_a_subdirectory_compiler_and_prints_the_shared_install_dir",
                "`node` is not installed",
            );
            return;
        }
        let _guard = env_lock();
        let helpers = tempfile::tempdir().unwrap();
        let repo = tempfile::tempdir().unwrap();
        // Temp dirs can sit behind a symlink (macOS) and node reports the
        // real path, so work from the real root.
        let real_root = std::fs::canonicalize(repo.path()).unwrap();
        let root = real_root.as_path();
        let stub = root
            .join("frontend")
            .join("node_modules")
            .join("typescript");
        std::fs::create_dir_all(&stub).unwrap();
        touch(&root.join("frontend").join("tsconfig.json"));
        let marker = root.join("loaded");
        // No compiler API: tsindex must refuse it exactly as it refuses a
        // compiler outside the supported range.
        std::fs::write(
            stub.join("index.js"),
            format!(
                "require('fs').writeFileSync({:?}, __filename);\nmodule.exports = {{ version: '7.0.0' }};\n",
                marker.display().to_string()
            ),
        )
        .unwrap();
        std::env::remove_var("NODE_PATH");
        std::env::set_var(embedded_helpers::HELPER_DIR_ENV, helpers.path());
        let script = embedded_helpers::ensure(&embedded_helpers::TSINDEX).unwrap();
        let install = typescript_install_dir().unwrap();
        let helper = ResolvedHelper {
            path: script,
            kind: HelperKind::NodeScript,
            source: "test".into(),
        };
        let ran = run_helper(
            Lang::TypeScript,
            &helper,
            root,
            "repo",
            &[],
            None,
            false,
            &budget::Limits::none(),
        );
        std::env::remove_var(embedded_helpers::HELPER_DIR_ENV);
        let (kind, reason) = ran
            .unwrap()
            .expect_err("a compiler without the API is refused");
        assert_eq!(kind, DegradeKind::NotInstalled, "{reason}");
        let loaded =
            std::fs::read_to_string(&marker).expect("the subdirectory's typescript was loaded");
        assert!(
            Path::new(loaded.trim()).starts_with(&stub),
            "tsindex must load the compiler from frontend/node_modules, loaded {loaded}"
        );
        assert!(
            reason.contains(&format!("--prefix {} ", install.display())),
            "{reason}"
        );
    }

    fn ladder_finding(id: &str) -> render::Finding {
        render::Finding {
            id: id.to_string(),
            site: "src/a.ts:12".into(),
            description: "no bound anywhere".into(),
            disposition: "unjudged".into(),
            severity: String::new(),
            incident_count: 0,
            critical_count: 0,
            control: String::new(),
            fix: String::new(),
            site_count: 3,
            example_sites: vec!["src/a.ts:12".into()],
            sites: vec!["src/a.ts:12".into()],
            class_rule: "kysely.SelectQueryBuilder.execute".into(),
            suppressed: false,
            gate_exempt: false,
            factors: Vec::new(),
            shadow_severity: String::new(),
            provenance: Default::default(),
            detail: String::new(),
        }
    }

    #[test]
    fn explain_hint_resolves_from_the_persisted_last_scan() {
        // Regression: the ladder prints `rvl explain <id>`;
        // that verbatim command must find the id WITHOUT re-running the scan's
        // inputs. Persist a ladder, then resolve the id from the state file.
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("last-scan.json");
        save_last_scan(&state, dir.path(), &[ladder_finding("qocr")]);

        let (f, root) =
            finding_from_last_scan(&state, "qocr", false).expect("id must resolve from state");
        assert_eq!(f.class_rule, "kysely.SelectQueryBuilder.execute");
        assert_eq!(
            std::path::PathBuf::from(&root),
            std::fs::canonicalize(dir.path()).unwrap(),
            "suppress needs the recorded scan root for its waiver file"
        );
        assert!(
            finding_from_last_scan(&state, "zzzz", false).is_none(),
            "an id from a different scan must fall through to a live re-scan"
        );
    }

    #[test]
    fn explicit_dev_overrides_bypass_the_last_scan_state() {
        // --retrieved/--specs-file/--judgments ask for a live re-scan of those
        // exact inputs; stale state must not shadow them.
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("last-scan.json");
        save_last_scan(&state, dir.path(), &[ladder_finding("qocr")]);
        assert!(finding_from_last_scan(&state, "qocr", true).is_none());
    }

    #[test]
    fn missing_or_corrupt_state_is_just_no_last_scan() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("last-scan.json");
        assert!(load_last_scan(&state).is_none(), "missing file");
        std::fs::write(&state, "not json").unwrap();
        assert!(load_last_scan(&state).is_none(), "corrupt file");
    }

    // --- rvl-cli data-command surface: the ported commands
    // parse with rvl-cli's subcommand/flag spelling, both --flag=value and
    // --flag value forms, and unknown flags fail (clap exits 2). ---

    #[test]
    fn data_command_surface_parses_rvl_cli_spellings() {
        for argv in [
            vec!["rvl", "login"],
            vec!["rvl", "logout"],
            vec!["rvl", "status"],
            vec![
                "rvl",
                "risk",
                "list",
                "--status=applicable",
                "--service",
                "checkout-api",
                "--limit=50",
            ],
            vec![
                "rvl",
                "risk",
                "ready",
                "--limit",
                "20",
                "--category=change_management",
            ],
            vec!["rvl", "risk", "show", "R-001", "--format=json"],
            vec!["rvl", "risk", "context", "CR-001", "--format", "json"],
            vec!["rvl", "risk", "stale"],
            vec![
                "rvl",
                "risk",
                "resolve",
                "R-001",
                "--reason",
                "Fixed by timeout",
            ],
            vec!["rvl", "risk", "accept", "R-001", "--reason=known cost"],
            vec![
                "rvl",
                "control",
                "list",
                "--category=fault_tolerance",
                "--format=json",
            ],
            vec!["rvl", "control", "show", "RC-018", "--format=json"],
            vec![
                "rvl",
                "knowledge",
                "search",
                "circuit",
                "breaker",
                "--limit=5",
                "--min-class=best",
            ],
            vec![
                "rvl",
                "knowledge",
                "facts",
                "--vertical=fault-tolerance",
                "--technology=go",
            ],
            vec![
                "rvl",
                "knowledge",
                "procedures",
                "--control=RC-018",
                "--format=json",
            ],
            vec![
                "rvl",
                "knowledge",
                "patterns",
                "--type=failure_mode",
                "--min-occurrences=3",
            ],
            // The plugin scan.md Step 3C invocations, verbatim.
            vec![
                "rvl",
                "knowledge",
                "graph-search",
                "timeout failures",
                "--depth=2",
                "--types=causes,depends_on",
                "--limit=5",
            ],
            vec![
                "rvl",
                "knowledge",
                "foresight",
                "--entity-type=technology",
                "--entity-id=redis",
                "--depth=3",
                "--include-mitigations",
                "--format=json",
            ],
            vec![
                "rvl",
                "knowledge",
                "enrich",
                "--query=timeout failure",
                "--limit=10",
            ],
            vec![
                "rvl",
                "knowledge",
                "enrich",
                "--vertical=fault-tolerance",
                "--control=RC-018",
                "--technology=go",
            ],
            // The rvl-cli knowledge usage examples, verbatim.
            vec![
                "rvl",
                "knowledge",
                "relationships",
                "fact",
                "fact_abc12",
                "--format=json",
            ],
            vec![
                "rvl",
                "knowledge",
                "graph",
                "fact",
                "fact_abc12",
                "--depth=2",
                "--min-strength=0.3",
                "--type=causes,mitigates",
            ],
            vec!["rvl", "knowledge", "health"],
            vec![
                "rvl",
                "evidence",
                "submit",
                "--control=RC-018",
                "--type=code",
                "--name=CB impl",
                "--url=https://x",
                "--git-hash=abc",
            ],
            vec![
                "rvl",
                "evidence",
                "list",
                "--status=configured",
                "--limit=5",
            ],
            vec!["rvl", "evidence", "verify", "ev-123", "--format=json"],
        ] {
            let joined = argv.join(" ");
            assert!(Cli::try_parse_from(&argv).is_ok(), "must parse: {joined}");
        }
    }

    #[test]
    fn data_command_unknown_flags_fail_like_rvl_cli() {
        for argv in [
            vec!["rvl", "risk", "list", "--bogus"],
            vec!["rvl", "risk", "stale", "--anything"],
            vec!["rvl", "control", "show"], // missing required code
            vec!["rvl", "knowledge", "search"], // missing required query
            vec!["rvl", "knowledge", "graph-search"], // missing required query
            vec!["rvl", "knowledge", "graph-search", "q", "--depth=0"], // depth must be >= 1
            vec!["rvl", "knowledge", "enrich", "--bogus"],
            vec!["rvl", "knowledge", "foresight", "--min-strength=abc"], // not a number
            vec!["rvl", "knowledge", "relationships", "fact"],           // missing entity id
            vec!["rvl", "knowledge", "graph", "fact", "f1", "--depth=0"], // depth must be >= 1
            vec!["rvl", "knowledge", "health", "--bogus"],
        ] {
            let joined = argv.join(" ");
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "must be a usage error: {joined}"
            );
        }
    }

    #[test]
    fn scan_agent_alias_parses_and_stays_deterministic() {
        // `rvl scan --agent` compat: the flag parses alongside normal scan
        // inputs; run() prints a notice and takes the deterministic path.
        let cli = Cli::try_parse_from(["rvl", "scan", "--agent", "some/path"]).unwrap();
        match cli.cmd {
            Some(Cmd::Scan { agent, path, .. }) => {
                assert!(agent);
                assert_eq!(path, Some(PathBuf::from("some/path")));
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn scan_submission_flags_parse_like_rvl_cli() {
        // The submission surface: flag names match rvl-cli
        // exactly so existing skill content invoking
        // `rvl scan --service X --target Y --scan-dir DIR` works verbatim.
        let cli = Cli::try_parse_from([
            "rvl",
            "scan",
            "--service",
            "checkout-api",
            "--target",
            "/tmp/proj",
            "--scan-dir",
            ".revelara/scan-parts",
            "--cleanup-on-success",
            "--timeout",
            "90s",
            "--format",
            "json",
        ])
        .unwrap();
        match cli.cmd {
            Some(Cmd::Scan {
                service,
                target,
                scan_dir,
                cleanup_on_success,
                timeout,
                format,
                stdin,
                file,
                ..
            }) => {
                assert_eq!(service.as_deref(), Some("checkout-api"));
                assert_eq!(target, Some(PathBuf::from("/tmp/proj")));
                assert_eq!(scan_dir, Some(PathBuf::from(".revelara/scan-parts")));
                assert!(cleanup_on_success);
                assert_eq!(timeout.as_deref(), Some("90s"));
                assert_eq!(format.as_deref(), Some("json"));
                assert!(!stdin);
                assert!(file.is_none());
            }
            _ => panic!("expected scan"),
        }

        // Short-flag spellings (-s/-t/-f) and --stdin.
        let cli =
            Cli::try_parse_from(["rvl", "scan", "-s", "svc", "-t", ".", "-f", "findings.json"])
                .unwrap();
        match cli.cmd {
            Some(Cmd::Scan { service, file, .. }) => {
                assert_eq!(service.as_deref(), Some("svc"));
                assert_eq!(file, Some(PathBuf::from("findings.json")));
            }
            _ => panic!("expected scan"),
        }
        let cli = Cli::try_parse_from(["rvl", "scan", "--service", "svc", "--stdin"]).unwrap();
        match cli.cmd {
            Some(Cmd::Scan { stdin, .. }) => assert!(stdin),
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn plain_scan_parses_without_submission_flags() {
        // The deterministic scan surface is untouched: no submission flag,
        // no submission routing inputs set.
        let cli = Cli::try_parse_from(["rvl", "scan", "some/path"]).unwrap();
        match cli.cmd {
            Some(Cmd::Scan {
                service,
                scan_dir,
                file,
                stdin,
                path,
                ..
            }) => {
                assert!(service.is_none() && scan_dir.is_none() && file.is_none() && !stdin);
                assert_eq!(path, Some(PathBuf::from("some/path")));
            }
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn submission_only_flags_are_stray_on_a_deterministic_scan() {
        // every one of these was accepted and silently dropped.
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                team: Some("backend-team"),
                ..Default::default()
            }),
            vec!["--team"]
        );
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                format: Some("json"),
                ..Default::default()
            }),
            vec!["--format"]
        );
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                timeout: Some("90s"),
                ..Default::default()
            }),
            vec!["--timeout"]
        );
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                cleanup_on_success: true,
                ..Default::default()
            }),
            vec!["--cleanup-on-success"]
        );
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                target: Some(Path::new("/tmp/p")),
                ..Default::default()
            }),
            vec!["--target"]
        );
        // Every flag at once still names every flag: a reader who typed two
        // must not have to run twice to learn about the second.
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                team: Some("t"),
                target: Some(Path::new("/tmp/p")),
                cleanup_on_success: true,
                timeout: Some("90s"),
                format: Some("json"),
                ci: true,
                review: true,
                cs_file: Some(Path::new("/tmp/cs.json")),
            }),
            vec![
                "--team",
                "--target",
                "--cleanup-on-success",
                "--timeout",
                "--format",
                "--ci",
                "--review",
                "--cs-file"
            ]
        );
        // `--ci` is stray for the same reason `--format` is: it IS
        // `--format json`, so a deterministic scan would drop a requested
        // output contract on the floor (item 2).
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                ci: true,
                ..Default::default()
            }),
            vec!["--ci"]
        );
        // an earlier change item 3: `--review` carries a scan_mode and
        // `--cs-file` an entire control structure, so both DROP something on
        // a deterministic scan — the `--ci` rule, not the `--auto-infer` one.
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                review: true,
                ..Default::default()
            }),
            vec!["--review"]
        );
        assert_eq!(
            stray_submission_flags(&SubmissionFlags {
                cs_file: Some(Path::new("/tmp/cs.json")),
                ..Default::default()
            }),
            vec!["--cs-file"]
        );
        // `--auto-infer` is NOT stray: it selects the mode submission
        // already uses, so it drops nothing anywhere.
        assert!(
            Cli::try_parse_from(["rvl", "scan", ".", "--auto-infer"]).is_ok(),
            "--auto-infer must parse on a deterministic scan"
        );
    }

    // --- rvl-cli surface parity ---

    /// THE PREMISE THIS TEST USED TO PIN WAS FALSE. It read:
    /// "`--control \"\"` is an explicit empty argument in both CLIs", and used
    /// it to justify dropping only the `--control=` SHAPE from argv. rvl-cli
    /// draws no such distinction: `cliutil.FlagValue` (cliutil.go:69-79)
    /// returns `""` for `--control=` AND for `--control ''`, and the consumer
    /// then decides — `evidence.go:304` guards `if controlCode != ""`, so
    /// BOTH spellings mean "no filter". Dropping one shape at argv therefore
    /// fixed half the divergence and created three new ones (empty numeric
    /// flags silently defaulted, misspelled `--x=` flags silently ignored,
    /// `--reason=` silently replaced by a default).
    ///
    /// What is true, and what this test now pins: clap hands the subcommand
    /// `Some("")` for both spellings, identically, and the consumer applies
    /// the rule recorded in `empty_flag::SEMANTICS`.
    #[test]
    fn both_empty_spellings_parse_identically_and_are_left_to_the_consumer() {
        for (equals, space) in [
            (
                vec!["rvl", "evidence", "list", "--control="],
                vec!["rvl", "evidence", "list", "--control", ""],
            ),
            (
                vec!["rvl", "knowledge", "procedures", "--control="],
                vec!["rvl", "knowledge", "procedures", "--control", ""],
            ),
            (
                vec!["rvl", "risk", "list", "--service="],
                vec!["rvl", "risk", "list", "--service", ""],
            ),
            (
                vec!["rvl", "control", "list", "--category="],
                vec!["rvl", "control", "list", "--category", ""],
            ),
        ] {
            let a = Cli::try_parse_from(&equals).unwrap_or_else(|e| panic!("{equals:?}: {e}"));
            let b = Cli::try_parse_from(&space).unwrap_or_else(|e| panic!("{space:?}: {e}"));
            assert_eq!(
                empty_string_flags(&a),
                empty_string_flags(&b),
                "{equals:?} and {space:?} must parse to the same thing"
            );
            assert_eq!(
                empty_string_flags(&a),
                1,
                "{equals:?}: the empty value must reach the consumer, not be \
                 deleted from argv"
            );
        }
    }

    /// How many of the parsed command's string flags carry an empty value.
    /// Only the flags the cases above set are inspected, which is enough to
    /// tell "reached the consumer as Some(\"\")" from "deleted at argv".
    fn empty_string_flags(cli: &Cli) -> usize {
        use rvl_data::{
            control::ControlCmd, evidence::EvidenceCmd, knowledge::KnowledgeCmd, risk::RiskCmd,
        };
        let n = |v: &Option<String>| usize::from(v.as_deref() == Some(""));
        match &cli.cmd {
            Some(Cmd::Evidence {
                cmd: EvidenceCmd::List { control, .. },
            }) => n(control),
            Some(Cmd::Knowledge {
                cmd: KnowledgeCmd::Procedures { control, .. },
            }) => n(control),
            Some(Cmd::Risk {
                cmd: RiskCmd::List { service, .. },
            }) => n(service),
            Some(Cmd::Control {
                cmd: ControlCmd::List { category, .. },
            }) => n(category),
            _ => panic!("unexpected command shape"),
        }
    }

    /// The invocations from the parity diff still PARSE — the fix removed the
    /// argv strip, it did not make empty values a parse error. What each one
    /// then means is the consumer's decision, recorded per flag in
    /// `empty_flag::SEMANTICS` and exercised end-to-end against a stub server
    /// in `tests/empty_flag_parity.rs`.
    #[test]
    fn empty_valued_flags_still_parse_on_the_commands_that_regressed() {
        for argv in [
            vec!["rvl", "evidence", "list", "--control="],
            vec!["rvl", "knowledge", "procedures", "--control="],
            vec!["rvl", "knowledge", "enrich", "--technology=", "--query="],
            vec!["rvl", "risk", "list", "--service="],
            vec!["rvl", "control", "list", "--category="],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        }
        // ...but the flags whose empty value rvl-cli REJECTS are still
        // rejected, which the argv strip had disabled wholesale.
        for argv in [
            vec!["rvl", "risk", "list", "--limit="],
            vec!["rvl", "evidence", "list", "--limit="],
            vec!["rvl", "knowledge", "facts", "--offset="],
            vec!["rvl", "risk", "list", "--serivce="],
        ] {
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "{argv:?} must be a usage error"
            );
        }
    }

    /// rvl-cli spells this as a subcommand and has no `--version` flag; this
    /// binary answers to both (item 3).
    #[test]
    fn version_is_accepted_as_a_subcommand_and_as_a_flag() {
        assert!(matches!(
            Cli::try_parse_from(["rvl", "version"]).unwrap().cmd,
            Some(Cmd::Version)
        ));
        // clap intercepts `--version` before producing a Cmd.
        let Err(err) = Cli::try_parse_from(["rvl", "--version"]) else {
            panic!("--version must be intercepted by clap");
        };
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
    }

    /// `--ci` and `--auto-infer` are rvl-cli's documented public surface and
    /// must parse rather than exit 2 (item 2).
    #[test]
    fn ci_and_auto_infer_parse_and_ci_selects_the_json_contract() {
        match Cli::try_parse_from([
            "rvl",
            "scan",
            "--service",
            "api",
            "--stdin",
            "--ci",
            "--auto-infer",
        ])
        .unwrap()
        .cmd
        {
            Some(Cmd::Scan {
                ci,
                auto_infer,
                format,
                ..
            }) => {
                assert!(ci);
                assert!(auto_infer);
                // --ci is the alias; the resolution to json happens at
                // dispatch so an explicit --format can still win.
                assert_eq!(format, None);
            }
            _ => panic!("expected scan"),
        }
    }

    /// `--review` and `--cs-file` parse on a submission and reach
    /// [`rvl_data::scan_submit::SubmitArgs`] (item 3).
    #[test]
    fn review_and_cs_file_parse_on_a_submission() {
        match Cli::try_parse_from([
            "rvl",
            "scan",
            "--service",
            "api",
            "--stdin",
            "--review",
            "--cs-file",
            "cs.json",
        ])
        .unwrap()
        .cmd
        {
            Some(Cmd::Scan {
                review,
                cs_file,
                auto_infer,
                ..
            }) => {
                assert!(review);
                assert!(!auto_infer);
                assert_eq!(cs_file, Some(PathBuf::from("cs.json")));
            }
            _ => panic!("expected scan"),
        }
    }

    /// rvl-cli resolves `--ci > --auto-infer > --review`, so `--auto-infer`
    /// with `--review` sends "auto". The dispatch expresses that by
    /// cancelling `review`; assert the cancellation rule itself.
    #[test]
    fn auto_infer_outranks_review_the_way_rvl_cli_does() {
        for (auto_infer, review, want) in [
            (false, false, false),
            (false, true, true),
            (true, true, false),
            (true, false, false),
        ] {
            assert_eq!(
                review && !auto_infer,
                want,
                "auto_infer={auto_infer} review={review}"
            );
        }
    }

    /// rvl-cli's `--all` is this binary's "omit the harness name".
    #[test]
    fn plugin_all_is_an_alias_for_the_whole_sweep() {
        assert_eq!(resolve_all_alias(None, true).unwrap(), None);
        assert_eq!(
            resolve_all_alias(Some("claude".into()), false).unwrap(),
            Some("claude".into())
        );
        // Naming a harness AND --all is contradictory; refuse rather than
        // silently picking one.
        let err = resolve_all_alias(Some("claude".into()), true).unwrap_err();
        assert!(err.to_string().contains("cannot be combined"), "{err}");

        for argv in [
            vec!["rvl", "plugin", "install", "--all"],
            vec!["rvl", "plugin", "update", "--all"],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        }
    }

    /// `--no-context-files` is accepted wherever the managed blocks would be
    /// written.
    #[test]
    fn no_context_files_is_accepted_on_init_and_the_plugin_commands() {
        for argv in [
            vec!["rvl", "init", "--no-context-files"],
            vec!["rvl", "plugin", "install", "claude", "--no-context-files"],
            vec!["rvl", "plugin", "update", "--no-context-files"],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        }
    }

    /// rvl-cli's `knowledge health` takes no arguments and ignores whatever
    /// it is given, exiting 0 (item 8).
    #[test]
    fn knowledge_health_accepts_and_ignores_format() {
        Cli::try_parse_from(["rvl", "knowledge", "health", "--format=json"]).unwrap();
        Cli::try_parse_from(["rvl", "knowledge", "health"]).unwrap();
    }

    #[test]
    fn an_unflagged_deterministic_scan_has_nothing_stray() {
        // The defaults must never trip the check — that is the property that
        // makes this a hard error rather than a warning. Clap gives these
        // flags no default value, so absent is `None`/`false`.
        assert!(stray_submission_flags(&SubmissionFlags::default()).is_empty());
        let cli = Cli::try_parse_from(["rvl", "scan", "some/path"]).unwrap();
        match cli.cmd {
            Some(Cmd::Scan {
                team,
                target,
                cleanup_on_success,
                timeout,
                format,
                ci,
                review,
                cs_file,
                ..
            }) => assert!(stray_submission_flags(&SubmissionFlags {
                team: team.as_deref(),
                target: target.as_deref(),
                cleanup_on_success,
                timeout: timeout.as_deref(),
                format: format.as_deref(),
                ci,
                review,
                cs_file: cs_file.as_deref(),
            })
            .is_empty()),
            _ => panic!("expected scan"),
        }
    }

    #[test]
    fn stray_flag_error_names_the_flag_and_what_it_requires() {
        let msg = stray_submission_flag_error(&["--team"]);
        assert!(msg.contains("--team"), "must name the flag: {msg}");
        assert!(
            msg.contains("--scan-dir") && msg.contains("--service"),
            "must name what selects submission mode: {msg}"
        );
        let msg = stray_submission_flag_error(&["--team", "--format"]);
        assert!(msg.contains("--team") && msg.contains("--format"), "{msg}");
    }

    #[test]
    fn submission_selectors_are_exactly_the_documented_five() {
        // The dispatch guard and the stray-flag check read the same rule from
        // this function; if a sixth selector is added, it is added here.
        assert!(selects_submission(true, None, None, None, false));
        assert!(selects_submission(
            false,
            Some(Path::new("f.json")),
            None,
            None,
            false
        ));
        assert!(selects_submission(
            false,
            None,
            Some(Path::new("parts")),
            None,
            false
        ));
        assert!(selects_submission(false, None, None, Some("svc"), false));
        assert!(selects_submission(false, None, None, None, true));
        assert!(!selects_submission(false, None, None, None, false));
    }

    #[test]
    fn scan_hook_flag_parses_with_incremental() {
        // The hook-adjudication surface: `--hook <name>` rides
        // the normal scan invocation a git hook makes.
        let cli = Cli::try_parse_from([
            "rvl",
            "scan",
            "--incremental",
            "--hook",
            "pre-commit",
            "some/path",
        ])
        .unwrap();
        match cli.cmd {
            Some(Cmd::Scan {
                hook, incremental, ..
            }) => {
                assert!(incremental);
                assert_eq!(hook.as_deref(), Some("pre-commit"));
            }
            _ => panic!("expected scan"),
        }
    }

    // --- the "Specs:" section of `status` ---

    /// A fresh signing key and the keyset that trusts it alone.
    fn status_test_keys() -> (ed25519_dalek::SigningKey, Keyset) {
        let signing = ed25519_dalek::SigningKey::from_bytes(&rand::random());
        let hex_pub = hex::encode(signing.verifying_key().to_bytes());
        let keyset = Keyset::from_hex(&[hex_pub.as_str()]).unwrap();
        (signing, keyset)
    }

    /// Sign an empty-payload envelope at `content_version` and install it
    /// into the store at `dir`.
    fn install_status_tier(
        dir: &std::path::Path,
        signing: &ed25519_dalek::SigningKey,
        keyset: &Keyset,
        content_version: &str,
    ) {
        use base64::Engine as _;
        use ed25519_dalek::Signer as _;
        let bytes = serde_json::to_vec(&serde_json::json!({
            "schema": 2,
            "content_version": content_version,
            "specs": {"apis": [], "configs": []},
        }))
        .unwrap();
        let sig = base64::engine::general_purpose::STANDARD.encode(signing.sign(&bytes).to_bytes());
        let outcome = CacheStore::open(dir).unwrap().install(&bytes, &sig, keyset);
        assert!(
            matches!(outcome, rvl_cache::SyncOutcome::Installed { .. }),
            "{outcome:?}"
        );
    }

    /// A version minted today, so no staleness note follows it.
    fn fresh_version(serial: u32) -> String {
        format!("{}.{serial}", rvl_cache::today_utc())
    }

    #[test]
    fn status_specs_lists_both_tiers_when_both_load() {
        let (signing, keyset) = status_test_keys();
        let dir = tempfile::tempdir().unwrap();
        let (oss_v, com_v) = (fresh_version(3), fresh_version(7));
        install_status_tier(
            &dir.path().join(rvl_cache::OSS_DIR),
            &signing,
            &keyset,
            &oss_v,
        );
        install_status_tier(dir.path(), &signing, &keyset, &com_v);
        let out = render_status_specs(
            &status_tiers(dir.path(), &keyset, TierFilter::Both),
            TierFilter::Both,
        );
        assert_eq!(
            out,
            format!(
                "\nSpecs:\n  oss tier {oss_v} (schema 2, Current)\n  \
                 spec cache {com_v} (schema 2, Current)\n"
            )
        );
    }

    #[test]
    fn status_specs_says_an_absent_commercial_tier_is_not_installed() {
        let (signing, keyset) = status_test_keys();
        let dir = tempfile::tempdir().unwrap();
        let oss_v = fresh_version(1);
        install_status_tier(
            &dir.path().join(rvl_cache::OSS_DIR),
            &signing,
            &keyset,
            &oss_v,
        );
        let out = render_status_specs(
            &status_tiers(dir.path(), &keyset, TierFilter::Both),
            TierFilter::Both,
        );
        assert_eq!(
            out,
            format!(
                "\nSpecs:\n  oss tier {oss_v} (schema 2, Current)\n  \
                 spec cache: not installed (run '{BIN} sync')\n"
            )
        );
    }

    #[test]
    fn status_specs_with_neither_tier_installed_reads_nothing_and_creates_nothing() {
        let (_signing, keyset) = status_test_keys();
        let dir = tempfile::tempdir().unwrap();
        let cache_dir = dir.path().join("never-synced");
        let out = render_status_specs(
            &status_tiers(&cache_dir, &keyset, TierFilter::Both),
            TierFilter::Both,
        );
        assert_eq!(
            out,
            format!(
                "\nSpecs:\n  oss tier: not installed (run '{BIN} sync')\n  \
                 spec cache: not installed (run '{BIN} sync')\n"
            )
        );
        assert!(!cache_dir.exists(), "a status must not create the cache");
    }

    #[test]
    fn status_specs_without_a_key_never_shows_the_commercial_tier_on_disk() {
        let (signing, keyset) = status_test_keys();
        let dir = tempfile::tempdir().unwrap();
        let (oss_v, com_v) = (fresh_version(2), fresh_version(9));
        install_status_tier(
            &dir.path().join(rvl_cache::OSS_DIR),
            &signing,
            &keyset,
            &oss_v,
        );
        install_status_tier(dir.path(), &signing, &keyset, &com_v);
        let com_hash = CacheStore::open(dir.path())
            .unwrap()
            .current_hash()
            .unwrap();
        let tiers = tier_filter(false, "");
        let out = render_status_specs(&status_tiers(dir.path(), &keyset, tiers), tiers);
        assert_eq!(
            out,
            format!(
                "\nSpecs:\n  oss tier {oss_v} (schema 2, Current)\n  \
                 spec cache: not loaded (no API key)\n"
            )
        );
        assert!(!out.contains(&com_v), "{out}");
        assert!(!out.contains(&com_hash), "{out}");
    }

    #[test]
    fn status_specs_puts_a_staleness_note_under_its_tier() {
        let (signing, keyset) = status_test_keys();
        let dir = tempfile::tempdir().unwrap();
        install_status_tier(
            &dir.path().join(rvl_cache::OSS_DIR),
            &signing,
            &keyset,
            "2020-03-04.1",
        );
        let tiers = tier_filter(false, "");
        let out = render_status_specs(&status_tiers(dir.path(), &keyset, tiers), tiers);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(
            lines[2], "  oss tier 2020-03-04.1 (schema 2, Current)",
            "{out}"
        );
        assert!(
            lines[3].starts_with("  oss tier: spec cache 2020-03-04.1 is "),
            "{out}"
        );
        assert_eq!(lines[4], "  spec cache: not loaded (no API key)", "{out}");
    }
}
