//! Human-facing scan output: the severity-ladder hook default and
//! the per-finding explain view. The raw verdict-count dump was correct but
//! unreadable; this groups findings by effective severity, says WHY each one
//! rises to blocking, and reserves the noisy detail for `rvl explain`.
//!
//! Two shapes:
//!   - ladder (hook default): findings grouped BLOCKING / ADVISORY, a coverage
//!     line, and a blocked-or-pass footer. Incident detail is counts only.
//!   - explain: one finding as an evidence block with the snippet, named
//!     incident citations, control, and fix. Invoked via `rvl explain`.

use rvl_data::BIN;
use rvl_spec::{DefaultBound, LockedVersion};
use std::fmt::Write as _;

/// When to emit ANSI color. Auto honors NO_COLOR and a non-tty stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Always,
    Never,
    Auto,
}

impl ColorMode {
    /// Resolve Auto against the environment: NO_COLOR set OR stdout not a tty
    /// means no color. `tty` is passed in so this stays pure and testable.
    pub fn resolve(self, no_color_env: bool, tty: bool) -> bool {
        match self {
            ColorMode::Always => true,
            ColorMode::Never => false,
            ColorMode::Auto => !no_color_env && tty,
        }
    }
}

/// Effective severity after weighting. Base severity can be ELEVATED by
/// incident evidence: a medium finding that matches critical corpus incidents
/// becomes blocking, because the corpus says this shape actually takes
/// systems down.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Section {
    Blocking,
    Advisory,
    /// Judged not worth surfacing (low_value); folded into coverage, not shown.
    Suppressed,
}

/// One finding as the renderer sees it: a class plus the site and evidence to
/// display. Built from a triaged item; the fields the incident corpus would
/// enrich are optional so the output degrades gracefully when they are absent.
/// Serde is derived because `scan` persists the rendered ladder to the
/// last-scan state file that `explain`/`suppress` resolve ids from.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Finding {
    /// Stable short id for `rvl explain <id>` and durable suppression.
    pub id: String,
    /// Primary site "file:line" shown in the ladder.
    pub site: String,
    /// One-line human description of the risk.
    pub description: String,
    /// The judged disposition: surface | rollup | low_value | depends | unjudged.
    pub disposition: String,
    /// Base severity string: high | medium | low | "" (unknown).
    pub severity: String,
    /// The judgment's shadow severity: low | medium | high | critical | "".
    /// Read only by [`would_block`]: `classify` and the exit code never read
    /// it. Defaulted so an older last-scan state still loads.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub shadow_severity: String,
    pub incident_count: u32,
    pub critical_count: u32,
    /// Control reference (e.g. "RC-019"), empty if none.
    pub control: String,
    /// The suggested fix, for the explain view.
    pub fix: String,
    pub site_count: usize,
    /// Extra example sites for the explain view.
    pub example_sites: Vec<String>,
    /// Every site of the row, never empty: a path waiver is judged against
    /// each one. Not persisted: waivers are applied before the last scan is
    /// saved.
    #[serde(skip)]
    pub sites: Vec<String>,
    /// The waiver key for this finding: the class key `client_type.method`
    /// (e.g. `db.RLSPool.QueryRow`). Matched case-insensitively against
    /// `.revelara.yaml` waivers; also the value written by `rvl suppress`.
    pub class_rule: String,
    /// Set when a `.revelara.yaml` waiver suppresses this finding. Folded into
    /// the Suppressed section like `low_value`, kept out of BLOCKING/ADVISORY.
    pub suppressed: bool,
    /// VISIBLE BUT NEVER BLOCKING. Under `--changed-only`, a
    /// repo-wide config finding in a file this change did not touch stays in
    /// the report -- the whole-tree view is what makes the config lane worth
    /// having -- but must not fail a commit that did not introduce it. That is
    /// the proportionality `--changed-only` exists for, without discarding the
    /// information.
    #[serde(default)]
    pub gate_exempt: bool,
    /// The causal factor codes (`CF-0007`) of `control`, from the spec
    /// cache's `control_factors`. Empty when the control has none or the
    /// cache predates the section; defaulted so an older last-scan state
    /// still loads.
    #[serde(default)]
    pub factors: Vec<String>,
    /// What the class judgment was authored from, for the explain view.
    /// Empty when the judgment carries none or the finding has no judgment;
    /// defaulted so an older last-scan state still loads. Display only:
    /// `classify` never reads it.
    #[serde(default, skip_serializing_if = "rvl_triage::Provenance::is_empty")]
    pub provenance: rvl_triage::Provenance,
    /// The paths, keys or names `description` counts, for the explain view
    /// and the uploaded finding's narrative. `description` is the uploaded
    /// title, so a list never goes there: see
    /// [`rvl_core::MAX_FINDING_TITLE_BYTES`]. Empty when there is no list;
    /// defaulted so an older last-scan state still loads.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// A row's `description` is the title of the finding a scan uploads, and the
/// server refuses the whole upload for one title over
/// [`rvl_core::MAX_FINDING_TITLE_BYTES`]. A lane that builds one longer has
/// put a list in it that belongs in the row's `detail`: debug builds stop
/// here, so a new rule cannot ship one. Never cut to fit.
pub fn debug_assert_titles_fit(findings: &[Finding]) {
    for f in findings {
        debug_assert!(
            f.description.len() <= rvl_core::MAX_FINDING_TITLE_BYTES,
            "{}: title of {} bytes is over {}; move its list to the detail: {}",
            f.class_rule,
            f.description.len(),
            rvl_core::MAX_FINDING_TITLE_BYTES,
            f.description
        );
    }
}

/// The git operation a blocking verdict stops. The verdict line
/// and the bypass hint are shared by both hooks and said "commit" on a push.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum GatedOperation {
    #[default]
    Commit,
    Push,
}

impl GatedOperation {
    /// The operation a `--hook <name>` gates. Only pre-push selects `Push`:
    /// no hook, pre-commit, and an unrecognized name keep the commit wording,
    /// which is what a scan at a keyboard is asking about.
    pub fn from_hook(hook: Option<&str>) -> Self {
        match hook {
            Some(h) if h.eq_ignore_ascii_case("pre-push") || h.eq_ignore_ascii_case("pre_push") => {
                GatedOperation::Push
            }
            _ => GatedOperation::Commit,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            GatedOperation::Commit => "commit",
            GatedOperation::Push => "push",
        }
    }
}

/// Coverage summary for the coverage section.
///
/// `resolved` counts every site the scanner reached a conclusion on: a bounded
/// blocking call, an unbounded one, OR a non-blocking call (`NotApplicable`).
/// The older "decided" number counted only blocking conclusions and so buried
/// the large set of calls the specs correctly resolve as non-blocking, making
/// coverage read far worse than it is. The remaining sites `abstain`, broken
/// out by lever so the reader sees WHY each is unresolved.
// No longer `Copy`: `degraded` is a Vec. Default is derived so a caller can
// build one with `..Default::default()` rather than restating every abstain
// bucket, which is how a new bucket gets silently forgotten at a call site.
#[derive(Debug, Clone, Default)]
pub struct Coverage {
    /// What a blocking verdict stops. Rides here because every ladder call
    /// already carries a `Coverage`, and the default keeps the commit wording.
    pub operation: GatedOperation,
    /// `rvl scan --blend` ran and its agent half did not answer for every
    /// undecided runtime site: vetoed, no agent, timed out,
    /// failed, malformed, or over the cap. Carries the reason. The footer
    /// then refuses "commit clean": the report is the deterministic half
    /// alone, and presenting it as the blend is the bug at a new
    /// seam. `None` when no blend ran or it completed.
    pub blend_incomplete: Option<String>,
    /// Agent gate rows whose site's class maps to no control. They stay
    /// advisory, and the coverage block says why: a row with no control
    /// cannot be waived by control, tracked on the coverage page, or tied to
    /// a causal factor.
    pub agent_no_control: usize,
    /// Distinct machine-generated files whose packets were dropped before
    /// evaluation. Reported, never silent: excluding files
    /// without saying so reads as having scanned them, and it moves every
    /// number above it.
    pub generated_skipped: usize,
    /// `newBuilder*` sites on protobuf message classes the repository's
    /// `.proto` files declare, dropped before evaluation. Same rule as
    /// `generated_skipped`: reported, never silent.
    pub proto_builders_skipped: usize,
    /// Test files each helper declined to read, per language.
    /// Same rule as `generated_skipped`: reported, never silent. Only
    /// languages with a non-zero count are listed.
    pub test_files_skipped: Vec<TestFilesSkipped>,
    /// Files a helper parsed only partly, per language. The
    /// packets from such a file are a floor: the parser dropped what it
    /// could not build. The full scan says so in the roll-call (`Partial`);
    /// the incremental path has no roll-call and reads the count off the
    /// packet index. Only languages with a non-zero count are listed.
    pub parse_incomplete: Vec<ParseIncomplete>,
    /// Workspaces whose declared dependencies were not installed, per
    /// language. The lane still scanned, from import syntax,
    /// which is a weaker scan than one that resolved types from the
    /// installed tree, and the roll-call above prints the same "N sites"
    /// for both. Only languages with a non-zero count are listed.
    pub dependencies_uninstalled: Vec<DependenciesUninstalled>,
    pub resolved: usize,
    pub total: usize,
    /// No spec for the API — the mint/coverage lever.
    pub abstain_no_spec: usize,
    /// Spec present but boundedness couldn't be established (search truncated,
    /// or the client's config spec names no field to check) — the
    /// retrieval-depth / out-of-code-bound lever.
    pub abstain_bounds: usize,
    /// Spec says blocking "depends" per call site — the per-site-judge lever.
    pub abstain_judge: usize,
    /// Any other undecided outcome.
    pub abstain_other: usize,
    /// Sites the specs resolved as BLOCKING BY DESIGN: a
    /// server main loop, an event loop, a blocking queue wait, a stream
    /// write. Counted inside `resolved` — the scanner reached a conclusion
    /// about them, and the conclusion is "waiting is the contract".
    ///
    /// They produce no finding, because there is no deadline to add. But the
    /// count and the identities are printed HERE rather than dropped: a class
    /// the reader saw yesterday and does not see today must be accounted for,
    /// or suppression is indistinguishable from a scanner that stopped
    /// looking.
    pub by_design: usize,
    /// The distinct `<class> (<role>)` labels behind `by_design`, sorted.
    pub by_design_classes: Vec<String>,
    /// A whole-pass degradation: the incremental path retrieved only part of
    /// the tree because a helper failed, so `total` describes the reused
    /// portion and NOT the repo. Distinct from `degraded`
    /// below, which names individual languages during a full retrieval.
    ///
    /// Load-bearing when the lane is EMPTY: "no call sites in scope" and "the
    /// retriever failed so we never looked" are opposite statements, and the
    /// first one printed over the second is the exact confusion this change
    /// exists to remove.
    pub degraded_note: Option<String>,
    /// A pass that read no code because the code it was asked about went
    /// unread exits nonzero instead of failing open. Set by the incremental
    /// path, which the git hooks run: its verdict is about the change, so a
    /// change nobody read has no verdict. The full scan leaves it off.
    pub unread_fails: bool,
    /// The scan budget ran out while code was still being read: a helper was
    /// killed or never started, or the incremental retrieval was cut. Some of
    /// the code in scope went unread, so the verdict is never "clean", and on
    /// a pass with `unread_fails` the exit is nonzero even when other sites
    /// were read.
    pub budget_cut: bool,
    /// The step a hook scan ran past its budget in, when the code was all
    /// read but the scan still took longer than its budget. Sets `budget_cut`
    /// too, so the verdict is never "clean"; this names the step.
    pub budget_ran_over: Option<String>,
    /// No API key, so the commercial tier was not loaded. When sites
    /// abstained for want of a spec, the footer says a key loads more specs.
    pub keyless: bool,
    /// Languages that contributed no packets at all. Distinct
    /// from the abstain buckets above, which count SITES the scanner reached
    /// and could not decide. These are languages it never got to look at, so
    /// the resolved/total ratio says nothing about them.
    pub degraded: Vec<DegradedLang>,
    /// Languages with production sources that the scan could not read while
    /// others were read: in the repository, or in the change on a
    /// `--changed-only` scan. The footer names them and refuses "clean"; the
    /// exit code still fails open.
    pub unread_langs: Vec<String>,
    /// Languages in the same scope that went unread only because their
    /// helper, or the toolchain it needs, is not installed. The footer names
    /// them and points at the install command under COVERAGE; neither "clean"
    /// nor NOT CLEAN, and the exit code is unchanged.
    pub not_installed_langs: Vec<String>,
    /// Per-language outcome for every language SEEN, including the ones that
    /// ran cleanly and the ones nothing can read.
    pub lang_status: Vec<LangStatus>,
    /// Which helper file ran per language, and how it was found.
    pub retrievers: Vec<RetrieverInfo>,
    /// The commercial spec cache loaded and carried ZERO API specs while call
    /// sites were in scope.
    pub empty_api_corpus: bool,
    /// The retrieval denominator per language that measures it.
    /// `resolved`/`total` above is resolution over RETRIEVED
    /// sites, and the extractor tables decide what is retrieved; this is how
    /// many call sites were retrieved out of the ones that exist, and which
    /// known I/O the tables left out. Empty when no helper reported one.
    pub retrieval: Vec<rvl_core::RetrievalCensus>,
    /// Resolved and no-spec counts per language, in first-seen
    /// order. The aggregate lines above cannot say WHICH language the no-spec
    /// sites belong to, and that is the fact that names the lever.
    pub by_lang: Vec<LangCoverage>,
    /// The repo-structure lane's verdict counts. `None` when
    /// the lane did not run, which renders no line at all.
    pub structure: Option<StructureCoverage>,
    /// The decision-model lane's lines: what it decided, the controls it
    /// abstained on because it does not serve them, and why it did not run
    /// when it did not. Empty when the lane is off.
    pub decision_model: Vec<String>,
}

/// One language's share of the resolved line. The language is the
/// one whose retriever read the site's file, so the split agrees with the
/// roll-call's site counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LangCoverage {
    pub lang: String,
    pub resolved: usize,
    pub total: usize,
    /// Sites that abstained for want of a spec. The other abstain levers are
    /// not split per language: only this one is a statement about the corpus.
    pub no_spec: usize,
}

impl LangCoverage {
    /// Below this many sites a zero is not evidence about an ecosystem.
    const LEVER_MIN_SITES: usize = 20;

    /// The resolved rate is ~0 AND missing specs are why: under 5% resolved,
    /// over enough sites to mean something, with no-spec the majority outcome.
    /// The last clause keeps the corpus from being blamed for a zero that
    /// unresolved bounds caused. A coverage HINT, never a gate.
    pub fn corpus_is_the_lever(&self) -> bool {
        self.total >= Self::LEVER_MIN_SITES
            && self.resolved * 20 < self.total
            && self.no_spec * 2 > self.total
    }
}

/// The per-language split and its lever lines.
pub fn render_lang_coverage(cov: &Coverage, color: bool) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    // One language: the split would only restate the aggregate line above it.
    if cov.by_lang.len() > 1 {
        let parts: Vec<String> = cov
            .by_lang
            .iter()
            .map(|l| {
                format!(
                    "{} {}/{} resolved ({} no spec)",
                    l.lang, l.resolved, l.total, l.no_spec
                )
            })
            .collect();
        let line = format!("  by language: {}", parts.join(" \u{00b7} "));
        let _ = writeln!(o, "{}", paint(&line, "2", color));
    }
    // An empty commercial cache has its own line and it is the truer one: the
    // corpus is empty for every language, which is a sync problem and not a
    // per-ecosystem gap.
    if cov.empty_api_corpus {
        return o;
    }
    // Yellow, like the other lines that change what the percentage means.
    for l in cov.by_lang.iter().filter(|l| l.corpus_is_the_lever()) {
        let line = format!(
            "  {}: {}/{} resolved \u{2014} the spec corpus carries {} specs matching this \
             language's ecosystem ({} no spec); minting them is the coverage lever here",
            l.lang,
            l.resolved,
            l.total,
            if l.resolved == 0 { "no" } else { "almost no" },
            l.no_spec
        );
        let _ = writeln!(o, "{}", paint(&line, "33", color));
    }
    o
}

/// How the repo-structure controls came out, one verdict per control. Only
/// violations reach the ladder, so without this line a reader cannot tell a
/// lane that found nothing from one that abstained on everything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StructureCoverage {
    pub violates: usize,
    pub satisfies: usize,
    pub abstain: usize,
    pub not_applicable: usize,
}

impl StructureCoverage {
    /// Count wire-string verdicts. `None` for no rows: the lane did not run.
    pub fn from_verdicts<'a>(verdicts: impl Iterator<Item = &'a str>) -> Option<Self> {
        let mut c = Self::default();
        for v in verdicts {
            match v {
                "violates" => c.violates += 1,
                "satisfies" => c.satisfies += 1,
                "not_applicable" => c.not_applicable += 1,
                _ => c.abstain += 1,
            }
        }
        (c.total() > 0).then_some(c)
    }

    pub fn total(&self) -> usize {
        self.violates + self.satisfies + self.abstain + self.not_applicable
    }
}

/// Printed whether or not any site is in scope: the census describes the repo,
/// not the sites this scan resolved.
///
/// Yellow when the corpus names I/O the tables skipped, because then the
/// resolved percentage above is known to exclude real I/O; dim otherwise.
pub fn render_retrieval(cov: &Coverage, color: bool) -> String {
    let mut o = String::new();
    for r in &cov.retrieval {
        let pct = 100.0 * r.candidates as f64 / r.calls_resolved.max(1) as f64;
        let missed: Vec<String> = r
            .unretrieved
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(surface, n)| format!("{surface} {n}"))
            .collect();
        let line = format!(
            "  {} retrieval: {} candidate call sites of {} resolved calls ({:.1}%) \u{00b7} known I/O not retrieved: {}",
            r.lang,
            r.candidates,
            r.calls_resolved,
            pct,
            if missed.is_empty() {
                "none".to_string()
            } else {
                missed.join(", ")
            }
        );
        let _ = writeln!(
            o,
            "{}",
            paint(&line, if missed.is_empty() { "2" } else { "33" }, color)
        );
        // Retrieval output for the fleet, never judged: the count says the
        // sites exist, and `--out` lists them as `protective_sites`.
        if r.protective_sites > 0 {
            let line = format!(
                "  {} protective sites (rate limiter decisions, not judged): {}",
                r.lang, r.protective_sites
            );
            let _ = writeln!(o, "{}", paint(&line, "2", color));
        }
    }
    o
}

/// The one-line per-language roll-call. Rendered whenever anything was seen, so
/// a lane that ran is visibly a lane that ran.
pub fn render_lang_status(cov: &Coverage, color: bool) -> String {
    use std::fmt::Write as _;
    // Nothing to say only when NOTHING was seen or skipped. The incremental
    // path has no roll-call (it reuses the index rather than running every
    // helper), and its skipped-test count must not vanish with it.
    if cov.lang_status.is_empty()
        && cov.retrievers.is_empty()
        && cov.generated_skipped == 0
        && cov.proto_builders_skipped == 0
        && cov.test_files_skipped.is_empty()
        && cov.parse_incomplete.is_empty()
        && cov.dependencies_uninstalled.is_empty()
    {
        return String::new();
    }
    let mut o = String::new();
    // The languages roll-call renders only when a language was seen; the
    // retrievers line below is independent, so a retriever list is never
    // dropped just because lang_status happens to be empty.
    if !cov.lang_status.is_empty() {
        let parts: Vec<String> = cov
            .lang_status
            .iter()
            .map(|s| match s.state {
                LangState::Scanned => format!("{} {} sites", s.lang, s.detail),
                LangState::Partial => format!("{} {}", s.lang, s.detail),
                LangState::Abstained => format!("{} abstained", s.lang),
                LangState::Failed => format!("{} FAILED", s.lang),
                LangState::Unsupported => format!("{} not supported ({})", s.lang, s.detail),
                LangState::NotInstalled => format!("{} helper not installed", s.lang),
                LangState::Skipped => format!(
                    "{} skipped ({}, test material only; --include-tests scans it)",
                    s.lang, s.detail
                ),
            })
            .collect();
        // Yellow when anything failed or parsed only partly: both change what
        // the numbers above it mean, an abstention or an unsupported language
        // does not.
        let any_failed = cov
            .lang_status
            .iter()
            .any(|s| matches!(s.state, LangState::Failed | LangState::Partial));
        let line = format!("  languages: {}", parts.join(" \u{00b7} "));
        let _ = writeln!(
            o,
            "{}",
            paint(&line, if any_failed { "33" } else { "2" }, color)
        );
    }
    // Name the helper FILE that ran and where resolution found it. A stale
    // helper shadowing via PATH is invisible in every other line of output —
    // the numbers above simply describe an older scanner than the one the
    // user thinks they ran.
    if !cov.retrievers.is_empty() {
        let parts: Vec<String> = cov
            .retrievers
            .iter()
            .map(|r| format!("{} {} ({})", r.lang, r.path, r.source))
            .collect();
        let line = format!("  retrievers: {}", parts.join(" \u{00b7} "));
        let _ = writeln!(o, "{}", paint(&line, "2", color));
        // an earlier change left the reader to notice that a path above was the wrong
        // one. A helper that is measurably not the shipped build gets its own
        // line, in the warning color, so the roll-call cannot be skimmed past.
        for r in &cov.retrievers {
            if let Some(drift) = &r.drift {
                let line = format!(
                    "  helper drift: {} {} ({}) {drift}",
                    r.lang, r.path, r.source
                );
                let _ = writeln!(o, "{}", paint(&line, "33", color));
            }
        }
    }
    if cov.generated_skipped > 0 {
        let g = format!(
            "  {} machine-generated file{} excluded (banner-declared; not editable, not counted)",
            cov.generated_skipped,
            if cov.generated_skipped == 1 { "" } else { "s" }
        );
        let _ = writeln!(o, "{}", paint(&g, "2", color));
    }
    if cov.proto_builders_skipped > 0 {
        let g = format!(
            "  {} generated protobuf builder site{} excluded (message construction, not a client call)",
            cov.proto_builders_skipped,
            if cov.proto_builders_skipped == 1 { "" } else { "s" }
        );
        let _ = writeln!(o, "{}", paint(&g, "2", color));
    }
    // Test paths a helper skipped: one line per language, in the
    // same dim register as the generated-file line above. A zero prints
    // nothing, so an absent line means nothing was skipped.
    for t in cov.test_files_skipped.iter().filter(|t| t.count > 0) {
        let line = format!(
            "  {}: {} test file{} skipped (tests are not scanned for API surfaces)",
            t.lang,
            t.count,
            if t.count == 1 { "" } else { "s" }
        );
        let _ = writeln!(o, "{}", paint(&line, "2", color));
    }
    // Files parsed only partly, or not read at all: one line per language,
    // in the warning color, because the counts above it are a floor for
    // those files. An unread file is named, so the reader can find it. Not
    // repeated for a lane the roll-call already printed as partial, which
    // says the same with its causes.
    for p in cov.parse_incomplete.iter().filter(|p| p.count > 0) {
        let in_roll_call = cov
            .lang_status
            .iter()
            .any(|s| s.lang == p.lang && matches!(s.state, LangState::Partial));
        if in_roll_call {
            continue;
        }
        let line = if p.unread {
            let one = p.count == 1;
            format!(
                "  {}: {} file{} NOT READ (could not be parsed); {} calls are not scanned: {}",
                p.lang,
                p.count,
                if one { "" } else { "s" },
                if one { "its" } else { "their" },
                name_paths(&p.paths)
            )
        } else {
            format!(
                "  {}: {} file{} INCOMPLETE: parse errors (a header not found or an \
             undeclared identifier); calls clang could not build are not counted",
                p.lang,
                p.count,
                if p.count == 1 { "" } else { "s" }
            )
        };
        let _ = writeln!(o, "{}", paint(&line, "33", color));
    }
    // A lane that scanned without its installed dependencies:
    // the roll-call's "N sites" is the same for a tree resolved from the
    // packages and one resolved from import syntax, so the weaker scan is
    // named here. Dim like the lines above it, because the lane did run; a
    // zero prints nothing.
    for d in cov.dependencies_uninstalled.iter().filter(|d| d.count > 0) {
        let line = format!(
            "  {}: {} workspace{} without installed dependencies \
             (client types resolved from import syntax: medium tier, no client versions)",
            d.lang,
            d.count,
            if d.count == 1 { "" } else { "s" }
        );
        let _ = writeln!(o, "{}", paint(&line, "2", color));
    }
    o
}

/// How many of one language's workspaces declare dependencies that are not
/// installed, so the helper resolved their client types from import syntax.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependenciesUninstalled {
    pub lang: String,
    pub count: usize,
}

/// How many of one language's files the helper parsed only partly, or, when
/// `unread`, could not read at all.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParseIncomplete {
    pub lang: String,
    pub count: usize,
    /// The files behind the count, repo-relative.
    pub paths: Vec<String>,
    /// The files were not read at all, so none of their calls was scanned
    /// and the verdict is not clean. A C/C++ unit with parse errors is read
    /// in part and is not `unread`.
    pub unread: bool,
}

/// Up to five of `paths`, then how many more: a COVERAGE line names the
/// files without growing with the repository.
fn name_paths(paths: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut out = paths
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if paths.len() > SHOWN {
        out.push_str(&format!(" and {} more", paths.len() - SHOWN));
    }
    out
}

/// How many test files one language's helper declined to read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestFilesSkipped {
    pub lang: String,
    pub count: usize,
}

/// The COVERAGE lines naming languages that contributed no packets.
/// Split out as a pure function so the abstained/failed
/// distinction is testable without building a whole ladder.
///
/// Rendered in yellow, not the dim grey the abstain buckets use: an abstain
/// bucket is a normal scan outcome, whereas a whole language going unscanned
/// changes what the resolved percentage above it means.
pub fn render_coverage_degradations(cov: &Coverage, color: bool) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    for d in &cov.degraded {
        let line = if d.abstained {
            format!("  {}: abstained \u{2014} {}", d.lang, d.reason)
        } else if d.not_installed {
            format!("  {}: not installed \u{2014} {}", d.lang, d.reason)
        } else {
            format!("  {}: retriever failed \u{2014} {}", d.lang, d.reason)
        };
        let _ = writeln!(o, "{}", paint(&line, "33", color));
    }
    o
}

/// What happened to one language in this scan, as rendered to the user.
///
/// The point is that SILENCE IS NEVER AMBIGUOUS.
/// Before this, a language that ran and found nothing, a language whose helper
/// declined, and a language nothing here can read all produced the same output:
/// none. On a Rust repo with four C files, cindex parsed all four, found no I/O
/// correctly, and the report mentioned C nowhere -- a reader could not tell it
/// had been looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LangStatus {
    pub lang: String,
    pub state: LangState,
    /// Site count for Scanned; the site count and what went unparsed for
    /// Partial; the reason for the others.
    pub detail: String,
}

/// Which helper file actually ran for a language, and where resolution found
/// it (env override, bundled next to the binary, or PATH).
#[derive(Debug, Clone)]
pub struct RetrieverInfo {
    pub lang: String,
    pub path: String,
    pub source: String,
    /// Set when this helper is not the build this binary ships and a shipped
    /// sibling exists to compare against: what differs, in words.
    pub drift: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LangState {
    /// The helper ran to completion. `detail` carries the packet count, which
    /// may legitimately be zero.
    Scanned,
    /// The helper ran to completion, but some units parsed only partly:
    /// clang recovered from errors, usually a header that is
    /// not installed, by dropping constructs, and any call inside one went
    /// with it. `detail` carries the site count, which is a floor, and why.
    Partial,
    /// The helper ran and declined, with a reason. Working as intended.
    Abstained,
    /// The helper could not run or errored. NOT working as intended.
    Failed,
    /// Sources are present and nothing here can read them. The third state,
    /// which used to be reported as nothing at all.
    Unsupported,
    /// The helper, or the toolchain it drives, is not installed.
    /// Asks the reader for an install command, not a bug
    /// report, so it must not read like a failure.
    NotInstalled,
    /// Detected, and deliberately not scanned: every file of
    /// the language is test material (testdata, fixtures, examples, docs) and
    /// another language is really present. No helper was resolved or run.
    /// `detail` carries the file count. Named in the roll-call because a
    /// language silently not scanned reads as scanned and clean.
    Skipped,
}

/// One language that produced no packets, as rendered to the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DegradedLang {
    pub lang: String,
    /// The helper ran and declined, as opposed to failing. Kept as a flag
    /// rather than folded into `reason` because the two must not read alike:
    /// an abstention is the tool working correctly, a failure is not.
    pub abstained: bool,
    /// The helper or its toolchain is absent. A third flag
    /// rather than a second meaning for `abstained`, because this line and the
    /// per-language roll-call must AGREE -- saying "not installed" in one and
    /// "retriever failed" in the other is worse than either alone.
    pub not_installed: bool,
    pub reason: String,
}

impl Coverage {
    pub fn abstain_total(&self) -> usize {
        self.abstain_no_spec + self.abstain_bounds + self.abstain_judge + self.abstain_other
    }

    /// No code site was scanned because a retriever could not read the code:
    /// "I could not look", never "I found nothing".
    pub fn nothing_scanned(&self) -> bool {
        self.total == 0 && self.degraded_note.is_some()
    }

    /// Files in the scan's scope that a helper could not read at all.
    pub fn unread_files(&self) -> usize {
        self.parse_incomplete
            .iter()
            .filter(|p| p.unread)
            .map(|p| p.count)
            .sum()
    }

    /// [`Coverage::nothing_scanned`] on a pass that refuses to fail open over
    /// it. The footer and the process exit code both read this, so they
    /// cannot disagree.
    pub fn unread_exit(&self) -> bool {
        self.unread_fails && (self.nothing_scanned() || self.budget_cut)
    }
}

/// What the config lane concluded for the settings of one (format, key). The
/// four counts are the lane's verdicts, so `violates / (violates +
/// satisfies)` is the fire rate of the spec that judges the key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConfigKeyCounts {
    pub violates: usize,
    pub satisfies: usize,
    pub abstain: usize,
    /// A conditional spec whose guard did not hold: resolved, and neither a
    /// site that fired nor one that passed.
    pub not_applicable: usize,
}

/// Coverage for the G6 config lane, rendered inside the COVERAGE section when
/// the lane saw anything. Mirrors [`Coverage`]'s lever-based abstain
/// breakdown, plus the identity-only sightings of unsupported config formats
/// (format id + file count, nothing else — the privacy contract).
#[derive(Debug, Clone, Default)]
pub struct ConfigCoverage {
    /// Config settings the lane reached a conclusion on.
    pub resolved: usize,
    pub total: usize,
    /// No spec for the (format, key) — the factory's authoring lever.
    pub abstain_no_spec: usize,
    /// The distinct `format key` identities behind `abstain_no_spec`. A count
    /// alone says the lever exists but not where to pull it: these are keys a
    /// retriever already emits and no spec judges, so each is a spec authorable
    /// with no retriever work. Identities only, never values — a key is shape,
    /// a value is content.
    pub no_spec_keys: std::collections::BTreeSet<String>,
    /// The effective value lives outside the repo (org/project setting).
    pub abstain_outside_repo: usize,
    /// Any other undecided outcome (low-confidence spec, unknown pattern).
    pub abstain_other: usize,
    /// Settings whose key the ledger marks vocabulary only: no spec judges
    /// them and none is wanted (`rvl_config::key_ledger`). Kept out of
    /// `abstain_no_spec` so that lever counts only real authoring gaps.
    pub vocabulary_only: usize,
    /// Verdict counts per (format, key), over every setting in `total`. The
    /// ladder names only the violating sites of a class; this also carries
    /// how many sites of the same key satisfied.
    pub by_key: std::collections::BTreeMap<(String, String), ConfigKeyCounts>,
    /// Config files a retriever claimed but could not parse.
    pub unparseable_files: usize,
    /// Sightings: (format identity, file count, a retriever for the format
    /// exists). The last field separates the authoring queue from files a
    /// supported retriever simply had nothing to take.
    pub sightings: Vec<(String, usize, bool)>,
}

impl ConfigCoverage {
    pub fn abstain_total(&self) -> usize {
        self.abstain_no_spec + self.abstain_outside_repo + self.abstain_other + self.vocabulary_only
    }
    /// Nothing to render: the lane saw no config at all.
    pub fn is_empty(&self) -> bool {
        self.total == 0 && self.unparseable_files == 0 && self.sightings.is_empty()
    }
}

/// A short, stable id for a finding class, for explain/suppress references.
/// Deterministic so the same finding keeps the same id across scans.
pub fn finding_id(class_key: &str) -> String {
    // FNV-1a over the class key, rendered base36, 4 chars. Collisions across a
    // single scan's handful of classes are vanishingly unlikely and cosmetic.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in class_key.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    let digits = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut out = [0u8; 4];
    for slot in out.iter_mut() {
        *slot = digits[(h % 36) as usize];
        h /= 36;
    }
    String::from_utf8(out.to_vec()).unwrap()
}

/// The effective severity section for a finding: base severity elevated by
/// incident evidence. Only `surface`/`rollup`/`depends` findings are shown;
/// `low_value` is suppressed; anything unjudged is advisory (surfaced, not
/// blocking — an un-triaged finding must not block a commit).
pub fn classify(f: &Finding) -> Section {
    // Gate-exempt findings are shown but can never reach BLOCKING, so the
    // printed verdict and the exit code stay in agreement.
    if f.gate_exempt && !f.suppressed {
        return Section::Advisory;
    }
    if f.suppressed || f.disposition == "low_value" {
        return Section::Suppressed;
    }
    let base_blocking = f.severity == "high";
    let elevated = f.critical_count > 0;
    if (base_blocking || elevated) && f.disposition == "surface" {
        Section::Blocking
    } else {
        Section::Advisory
    }
}

/// Whether `f` is ADVISORY today and would be BLOCKING were its severity its
/// shadow severity (`critical` counting as `high`). The same `classify` decides
/// both, so a gate-exempt or suppressed finding never qualifies. Display only:
/// the exit code and [`blocking_count`] never read it.
pub fn would_block(f: &Finding) -> bool {
    if f.shadow_severity.is_empty() || classify(f) != Section::Advisory {
        return false;
    }
    let severity = match f.shadow_severity.as_str() {
        "critical" => "high",
        s => s,
    };
    let shadow = Finding {
        severity: severity.to_string(),
        ..f.clone()
    };
    classify(&shadow) == Section::Blocking
}

/// How many findings land in BLOCKING after waivers/dispositions — i.e.
/// whether the ladder's footer says "blocked". The scan's exit code is derived
/// from this same function the footer uses, so the printed verdict and the
/// process status can never disagree (they did, for months).
pub fn blocking_count(findings: &[Finding]) -> usize {
    findings
        .iter()
        .filter(|f| classify(f) == Section::Blocking)
        .count()
}

fn paint(s: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

/// Render the severity-ladder hook output. `elapsed` is a caller-formatted
/// timing string (e.g. "scan complete in 0.42s"). `config` is the G6 config lane's
/// coverage (None or empty renders nothing extra); config FINDINGS themselves
/// ride in `findings` like any other finding, only the coverage lines differ.
pub fn render_ladder(
    findings: &[Finding],
    cov: Coverage,
    config: Option<&ConfigCoverage>,
    elapsed: &str,
    color: bool,
) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{} {}",
        paint(BIN, "1", color),
        paint(elapsed, "2", color)
    );
    o.push('\n');

    let blocking: Vec<&Finding> = findings
        .iter()
        .filter(|f| classify(f) == Section::Blocking)
        .collect();
    let advisory: Vec<&Finding> = findings
        .iter()
        .filter(|f| classify(f) == Section::Advisory)
        .collect();

    if !blocking.is_empty() {
        let _ = writeln!(
            o,
            "{} {}",
            paint("\u{25a0} BLOCKING", "31", color),
            paint("(base severity elevated by incident evidence)", "2", color)
        );
        for f in &blocking {
            write_finding_line(&mut o, f, color);
        }
        o.push('\n');
    }
    if !advisory.is_empty() {
        let _ = writeln!(o, "{}", paint("\u{25a0} ADVISORY", "33", color));
        for f in &advisory {
            write_finding_line(&mut o, f, color);
        }
        o.push('\n');
    }
    // A repeat of ADVISORY rows, never a move: these still count as advisory.
    let would: Vec<&&Finding> = advisory.iter().filter(|f| would_block(f)).collect();
    if !would.is_empty() {
        let _ = writeln!(
            o,
            "{} {}",
            paint("\u{25a0} WOULD BLOCK", "35", color),
            paint("(advisory today; does not block)", "2", color)
        );
        for f in would {
            write_finding_line(&mut o, f, color);
        }
        o.push('\n');
    }

    let _ = writeln!(o, "{}", paint("\u{25a0} COVERAGE", "32", color));
    // No call sites in scope at all. "0/0 API surfaces resolved
    // (0%)" is arithmetically fine and tells the reader nothing; under
    // --changed-only this is the ordinary case and the useful statement is that
    // the scan RAN and had nothing to look at. Said plainly so a developer
    // whose commit touched no call site does not read a silent zero as either a
    // pass they did not earn or a failure they did not cause.
    if cov.total == 0 {
        // "I found nothing" and "I could not look" must never print alike.
        match &cov.degraded_note {
            Some(note) => {
                let line =
                    format!("  call-site lane INCOMPLETE \u{2014} no sites were scanned: {note}");
                let _ = writeln!(o, "{}", paint(&line, "33", color));
            }
            // Not "none in scope" over a language nobody read: its helper is
            // not installed, and the line below names the install command.
            None if !cov.not_installed_langs.is_empty() => {
                let line = format!(
                    "  no API call sites read \u{2014} {} not checked",
                    cov.not_installed_langs.join(", ")
                );
                let _ = writeln!(o, "{}", paint(&line, "33", color));
            }
            None => {
                let line = "  no API call sites in scope \u{2014} nothing to resolve";
                let _ = writeln!(o, "{}", paint(line, "2", color));
            }
        }
    } else {
        let total = cov.total.max(1);
        let pct = 100 * cov.resolved / total;
        let cline = format!(
            "  {}/{} API surfaces resolved ({}%)",
            cov.resolved, cov.total, pct
        );
        let _ = writeln!(o, "{}", paint(&cline, "2", color));
        // Abstain breakdown, each bucket tied to the lever that closes it.
        let ab = cov.abstain_total();
        if ab > 0 {
            let mut parts: Vec<String> = Vec::new();
            if cov.abstain_no_spec > 0 {
                parts.push(format!("{} no spec", cov.abstain_no_spec));
            }
            if cov.abstain_bounds > 0 {
                parts.push(format!("{} unresolved bounds", cov.abstain_bounds));
            }
            if cov.abstain_judge > 0 {
                parts.push(format!("{} need per-site judge", cov.abstain_judge));
            }
            if cov.abstain_other > 0 {
                parts.push(format!("{} other", cov.abstain_other));
            }
            let aline = format!("  {} abstain \u{2014} {}", ab, parts.join(" \u{00b7} "));
            let _ = writeln!(o, "{}", paint(&aline, "2", color));
        }
        // Blocking by design. These sites resolved, and they
        // produce no finding because no deadline belongs on them — so this
        // line is where their count stays visible. Naming the classes is the
        // point: it is what lets a reader who disagrees with the call see it
        // and say so, rather than wonder why uvicorn.run stopped appearing.
        if cov.by_design > 0 {
            const MAX_SHOWN: usize = 8;
            let shown: Vec<&str> = cov
                .by_design_classes
                .iter()
                .take(MAX_SHOWN)
                .map(String::as_str)
                .collect();
            let more = cov.by_design_classes.len().saturating_sub(shown.len());
            let tail = if more > 0 {
                format!(" (+{more} more)")
            } else {
                String::new()
            };
            let bline = format!(
                "  {} site{} block by design \u{2014} {}{} \u{2014} waiting is the contract, so no deadline is expected",
                cov.by_design,
                if cov.by_design == 1 { "" } else { "s" },
                shown.join(" \u{00b7} "),
                tail
            );
            let _ = writeln!(o, "{}", paint(&bline, "2", color));
        }
        o.push_str(&render_lang_coverage(&cov, color));
    }
    // Outside the branch on purpose. A degraded language is the reason the G1
    // lane can be empty, so it must be reported precisely when total == 0; and
    // the config and structure lanes have their own findings, which the old
    // abort discarded along with everything else.
    if cov.total > 0 {
        if let Some(note) = &cov.degraded_note {
            let line = format!("  coverage is PARTIAL \u{2014} {note}");
            let _ = writeln!(o, "{}", paint(&line, "33", color));
        }
    }
    // Yellow like a degradation, because it is one: with zero API specs the
    // resolved line describes a corpus that judged nothing, not a repo that is
    // clean.
    if cov.empty_api_corpus {
        let line = format!(
            "  0 API specs in the commercial spec cache \u{2014} every API surface abstained as \
             no_spec; run `{BIN} sync`, and if it persists the published artifact is empty \
             (report it)"
        );
        let _ = writeln!(o, "{}", paint(&line, "33", color));
    }
    if cov.agent_no_control > 0 {
        let n = cov.agent_no_control;
        let line = format!(
            "  {n} agent violation{} advisory, not blocking \u{2014} no control maps to the \
             site's API class, so the row cannot be waived by control, tracked on the coverage \
             page, or tied to a causal factor",
            if n == 1 { "" } else { "s" }
        );
        let _ = writeln!(o, "{}", paint(&line, "33", color));
    }
    o.push_str(&render_retrieval(&cov, color));
    o.push_str(&render_lang_status(&cov, color));
    o.push_str(&render_coverage_degradations(&cov, color));
    if let Some(sc) = &cov.structure {
        let parts: Vec<String> = [
            (sc.violates, "violates"),
            (sc.satisfies, "satisfied"),
            (sc.abstain, "abstain"),
            (sc.not_applicable, "not applicable"),
        ]
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, label)| format!("{n} {label}"))
        .collect();
        let sline = format!(
            "  structure: {} repo controls \u{2014} {}",
            sc.total(),
            parts.join(" \u{00b7} ")
        );
        let _ = writeln!(o, "{}", paint(&sline, "2", color));
    }
    for line in &cov.decision_model {
        let _ = writeln!(o, "{}", paint(&format!("  {line}"), "2", color));
    }
    if let Some(cc) = config.filter(|cc| !cc.is_empty()) {
        if cc.total > 0 {
            let pct = 100 * cc.resolved / cc.total.max(1);
            let cline = format!(
                "  config: {}/{} settings resolved ({}%)",
                cc.resolved, cc.total, pct
            );
            let _ = writeln!(o, "{}", paint(&cline, "2", color));
            let ab = cc.abstain_total();
            if ab > 0 {
                let mut parts: Vec<String> = Vec::new();
                if cc.abstain_no_spec > 0 {
                    parts.push(format!("{} no spec", cc.abstain_no_spec));
                }
                if cc.abstain_outside_repo > 0 {
                    parts.push(format!("{} set outside repo", cc.abstain_outside_repo));
                }
                if cc.abstain_other > 0 {
                    parts.push(format!("{} other", cc.abstain_other));
                }
                if cc.vocabulary_only > 0 {
                    parts.push(format!("{} vocabulary only", cc.vocabulary_only));
                }
                let aline = format!("  config abstain \u{2014} {}", parts.join(" \u{00b7} "));
                let _ = writeln!(o, "{}", paint(&aline, "2", color));
            }
            // Name the authoring lever instead of only counting it. Capped, but
            // the remainder is stated: a silent truncation here would read as
            // "that is the whole queue".
            if !cc.no_spec_keys.is_empty() {
                const MAX_SHOWN: usize = 12;
                let shown: Vec<&str> = cc
                    .no_spec_keys
                    .iter()
                    .take(MAX_SHOWN)
                    .map(String::as_str)
                    .collect();
                let more = cc.no_spec_keys.len().saturating_sub(shown.len());
                let tail = if more > 0 {
                    format!(" (+{more} more)")
                } else {
                    String::new()
                };
                let kline = format!(
                    "  unjudged keys \u{2014} {}{}",
                    shown.join(" \u{00b7} "),
                    tail
                );
                let _ = writeln!(o, "{}", paint(&kline, "2", color));
            }
        }
        if cc.unparseable_files > 0 {
            let uline = format!(
                "  {} config file{} unparseable",
                cc.unparseable_files,
                if cc.unparseable_files == 1 { "" } else { "s" }
            );
            let _ = writeln!(o, "{}", paint(&uline, "2", color));
        }
        // Identity-only telemetry: format id + count, never content.
        let render_list = |v: &[(String, usize, bool)]| -> String {
            v.iter()
                .map(|(f, n, _)| format!("{f} ({n})"))
                .collect::<Vec<_>>()
                .join(" \u{00b7} ")
        };
        let unsupported: Vec<_> = cc
            .sightings
            .iter()
            .filter(|(_, _, has)| !has)
            .cloned()
            .collect();
        let declined: Vec<_> = cc
            .sightings
            .iter()
            .filter(|(_, _, has)| *has)
            .cloned()
            .collect();
        if !unsupported.is_empty() {
            // The authoring queue: nothing here reads these formats at all.
            let sline = format!(
                "  unsupported config formats sighted: {}",
                render_list(&unsupported)
            );
            let _ = writeln!(o, "{}", paint(&sline, "2", color));
        }
        if !declined.is_empty() {
            // Supported formats whose retriever declined these particular
            // files — normally a resource carrying nothing any spec asks
            // about. NOT a coverage gap, and it must not read as one.
            let sline = format!(
                "  supported formats, nothing to retrieve: {}",
                render_list(&declined)
            );
            let _ = writeln!(o, "{}", paint(&sline, "2", color));
        }
    }
    o.push('\n');

    let suppressed = findings
        .iter()
        .filter(|f| classify(f) == Section::Suppressed)
        .count();

    // THE VERDICT LINE MUST NOT SAY "CLEAN" OVER A SCAN THAT NEVER RAN.
    // The COVERAGE block above already distinguishes "I found
    // nothing" from "I could not look", but the FOOTER -- the one line a
    // committer actually reads -- said "commit clean" for both, so a machine
    // with no `python3` passed an unbounded `requests.get` under a green
    // checkmark. Same condition as the INCOMPLETE coverage line on purpose:
    // one predicate drives both, so the two sentences can never disagree
    // (invariant, applied to the prose instead of the exit code).
    //
    // A PARTIAL pass is not clean either: a language with production sources
    // that went unread is named on the verdict line, as when every language
    // fails. The exit code still fails open (per-language policy); only the
    // word "clean" is withheld.
    let nothing_scanned = cov.nothing_scanned();
    if blocking.is_empty() {
        let mut foot = format!(
            "{} {} advisory",
            if nothing_scanned
                || cov.budget_cut
                || cov.blend_incomplete.is_some()
                || !cov.unread_langs.is_empty()
                || !cov.not_installed_langs.is_empty()
                || cov.unread_files() > 0
            {
                paint("\u{26a0}", "33", color)
            } else {
                paint("\u{2713}", "32", color)
            },
            advisory.len()
        );
        if suppressed > 0 {
            let _ = write!(foot, " \u{00b7} {suppressed} suppressed");
        }
        if cov.unread_exit() && cov.budget_cut && !nothing_scanned {
            // Some of the change was read before the budget ran out, the rest
            // was not: no verdict on the change, so the same exit as reading
            // none of it.
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} the scan budget ran out before the changed code was \
                         all read (see COVERAGE); raise --scan-budget or scanner.timeout, \
                         then {} again",
                        cov.operation.as_str()
                    ),
                    "33",
                    color
                )
            );
        } else if cov.unread_exit() {
            // The incremental gate does not fail open over code it never
            // read: the run exits nonzero (EXIT_UNREAD) and names the step
            // that shows which language went unread and why.
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} 0 code sites scanned: the changed code went unread \
                         (see COVERAGE); run `{BIN} scan .` to see why, then {} again",
                        cov.operation.as_str()
                    ),
                    "33",
                    color
                )
            );
        } else if let (true, Some(step)) = (cov.budget_cut, &cov.budget_ran_over) {
            // A hook scan that read its code but ran past its budget after:
            // it fails open like a cut one, and names the step that ran over.
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} the scan ran past its budget in {step} (raise \
                         --scan-budget or scanner.timeout); {} allowed, rvl fails open",
                        cov.operation.as_str()
                    ),
                    "33",
                    color
                )
            );
        } else if cov.budget_cut {
            // A full scan, or a hook scan, fails open when the budget runs
            // out, but code went unread and the verdict line must not vouch
            // for it. Ahead of `nothing_scanned`: the budget is the reason.
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} the scan budget ran out before all code was read \
                         (see COVERAGE); {} allowed, rvl fails open",
                        cov.operation.as_str()
                    ),
                    "33",
                    color
                )
            );
        } else if nothing_scanned {
            // The exit code stays 0: a broken retriever is OUR defect and must
            // not block someone's commit (ruled an earlier change, and what
            // `--strict`'s help has always promised). So the verdict line is
            // the whole signal, and it has to carry the fact and the reason.
            // The languages that went unread are named, as they are when
            // some other language was read.
            let unread = if cov.unread_langs.is_empty() {
                String::new()
            } else {
                format!("{} not read; ", cov.unread_langs.join(", "))
            };
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} nothing was scanned ({unread}see COVERAGE); \
                         commit allowed, rvl fails open"
                    ),
                    "33",
                    color
                )
            );
        } else if !cov.unread_langs.is_empty() {
            // Some languages were read and one or more were not. Same
            // fail-open posture as above: the line carries the gap, and a
            // language whose helper is not installed is still named as such.
            let missing = not_installed_note(&cov.not_installed_langs)
                .map(|n| format!("; {n}"))
                .unwrap_or_default();
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} {} not scanned (see COVERAGE){missing}; \
                         {} allowed, rvl fails open",
                        cov.unread_langs.join(", "),
                        cov.operation.as_str()
                    ),
                    "33",
                    color
                )
            );
        } else if cov.unread_files() > 0 {
            // A file in scope that could not be read: the rest was scanned,
            // so the same fail-open posture as an unread language.
            let n = cov.unread_files();
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT CLEAN \u{2014} {n} file{} not read (see COVERAGE); \
                         {} allowed, rvl fails open",
                        if n == 1 { "" } else { "s" },
                        cov.operation.as_str()
                    ),
                    "33",
                    color
                )
            );
        } else if let Some(note) = not_installed_note(&cov.not_installed_langs) {
            // Nothing failed: a helper is simply not installed. The line says
            // which language went unchecked and where the install command is,
            // and vouches for nothing.
            let _ = writeln!(o, "{foot} \u{00b7} {}", paint(&note, "33", color));
        } else if let Some(why) = &cov.blend_incomplete {
            // Same fail-open posture as above: the agent being unavailable
            // must not block a commit, so the verdict line carries it.
            let _ = writeln!(
                o,
                "{foot} \u{00b7} {}",
                paint(
                    &format!(
                        "NOT A BLENDED RESULT \u{2014} {why} (see BLEND); \
                         deterministic half only, rvl fails open"
                    ),
                    "33",
                    color
                )
            );
        } else if cov.total == 0 {
            // NOT "clean" either: zero code sites is a scan with nothing to
            // judge (a docs-only change, code with no call sites), and the
            // line says that rather than vouching for code it never saw.
            let _ = writeln!(o, "{foot} \u{00b7} 0 code sites scanned (none in scope)");
        } else if cov.abstain_no_spec > 0 {
            // A call site with no spec was never checked, so the line does
            // not vouch for it. The exit code is unchanged.
            let n = cov.abstain_no_spec;
            let mut line = format!(
                "{foot} \u{00b7} {n} API call site{} not checked (no spec)",
                if n == 1 { "" } else { "s" }
            );
            if cov.keyless {
                line.push_str("; an API key loads more specs");
            }
            let _ = writeln!(o, "{line}");
        } else {
            let _ = writeln!(o, "{foot} \u{00b7} commit clean");
        }
    } else {
        let _ = writeln!(
            o,
            "{} blocked \u{2014} fix or suppress {} blocking finding{} to {}",
            paint("\u{2717}", "31", color),
            blocking.len(),
            if blocking.len() == 1 { "" } else { "s" },
            cov.operation.as_str()
        );
    }
    o
}

/// The verdict clause for languages whose helper is not installed, or `None`
/// when there are none.
pub fn not_installed_note(langs: &[String]) -> Option<String> {
    match langs.len() {
        0 => None,
        1 => Some(format!(
            "{} not checked: helper not installed (install command under COVERAGE)",
            langs[0]
        )),
        _ => Some(format!(
            "{} not checked: helpers not installed (install commands under COVERAGE)",
            langs.join(", ")
        )),
    }
}

/// It is EXPOSURE, not criticality -- reported as such so the reader is never
/// told a severity we didn't actually judge.
pub(crate) fn exposure_tier(site_count: usize) -> &'static str {
    if site_count >= 100 {
        "high"
    } else if site_count >= 10 {
        "medium"
    } else {
        "low"
    }
}

fn write_finding_line(o: &mut String, f: &Finding, color: bool) {
    let _ = writeln!(o, "  {} \u{2014} {}", f.site, f.description);
    let mut ev = String::new();
    if f.incident_count > 0 {
        ev = format!(
            "  evidence: {} corpus incident{}",
            f.incident_count,
            if f.incident_count == 1 { "" } else { "s" }
        );
        if f.critical_count > 0 {
            let _ = write!(ev, ", {} critical", f.critical_count);
        }
    }
    // A judged finding shows its severity; an unjudged one ranks by exposure
    // (blast radius) and says plainly the severity is unrated -- honest about
    // what the scanner knows vs. what a human review still owes it. Both
    // branches lead with "severity:" so a judged and an unjudged finding read
    // as the same kind of row. An unjudged reliability finding is ADVISORY BY
    // POLICY (un-triaged never blocks), so it is labelled that way — "not yet
    // graded (advisory)" — rather than as "unrated", which read as a defect.
    let meta = if f.severity.is_empty() {
        let plural = if f.site_count == 1 { "" } else { "s" };
        format!(
            "severity: not yet graded (advisory) \u{00b7} {} site{plural} \u{00b7} exposure {}{ev}",
            f.site_count,
            exposure_tier(f.site_count),
        )
    } else {
        let computed = if f.provenance.source_kind == "computed" {
            " (computed)"
        } else {
            ""
        };
        let mut m = format!("severity: {}{computed}{ev}", f.severity);
        if f.site_count > 1 {
            let _ = write!(m, "  \u{00b7} {} sites", f.site_count);
        }
        m
    };
    let _ = writeln!(o, "    {}", paint(&meta, "2", color));
    let mut tail = String::new();
    if !f.control.is_empty() {
        let _ = write!(tail, "control {}", f.control);
        if !f.factors.is_empty() {
            let _ = write!(tail, " (factors {})", f.factors.join(", "));
        }
        let _ = write!(tail, " \u{00b7} ");
    }
    let _ = write!(tail, "explain: {BIN} explain {}", f.id);
    let _ = writeln!(o, "    {}", paint(&tail, "2", color));
}

/// Render one finding as an evidence block (the explain view).
pub fn render_explain(f: &Finding, incidents: &[(String, bool, String)], color: bool) -> String {
    let mut o = String::new();
    let sev_label = if classify(f) == Section::Blocking {
        "block"
    } else {
        "warn"
    };
    let sev_color = if sev_label == "block" { "31" } else { "33" };
    let _ = writeln!(
        o,
        "{}: {}",
        paint(&format!("{sev_label}[{}]", f.id), sev_color, color),
        f.description
    );
    let _ = writeln!(o, "  {} {}", paint("-->", "36", color), f.site);
    if !f.detail.is_empty() {
        let _ = writeln!(o, "  {}: {}", paint("detail", "1", color), f.detail);
    }
    if f.incident_count > 0 {
        let _ = writeln!(
            o,
            "  {}: this shape is linked to {}",
            paint("why this matters", "1", color),
            paint(&format!("{} incidents", f.incident_count), "1", color)
        );
        for (name, critical, url) in incidents {
            let tag = if *critical { " (critical)" } else { "" };
            let _ = writeln!(o, "    \u{00b7} {}{} {}", name, tag, paint(url, "2", color));
        }
    }
    if !f.control.is_empty() {
        let _ = writeln!(o, "  {}: {}", paint("control", "1", color), f.control);
    }
    if !f.factors.is_empty() {
        let _ = writeln!(
            o,
            "  {}: {}",
            paint("factors", "1", color),
            f.factors.join(", ")
        );
    }
    if !f.fix.is_empty() {
        let _ = writeln!(o, "  {}: {}", paint("fix", "1", color), f.fix);
    }
    write_provenance(&mut o, &f.provenance, color);
    let _ = writeln!(
        o,
        "  {}",
        paint(
            &format!(
                "suppress: {BIN} suppress {} --reason=\"...\"  (writes .revelara.yaml, shared via git)",
                f.id
            ),
            "2",
            color
        )
    );
    if f.site_count > 1 {
        let _ = writeln!(
            o,
            "  {}",
            paint(
                &format!("{} sites total; examples:", f.site_count),
                "2",
                color
            )
        );
        for s in f.example_sites.iter().take(5) {
            let _ = writeln!(o, "    {}", paint(s, "2", color));
        }
    }
    o
}

/// The "authored from" block of the explain view: the kind, the refs as
/// given (never looked up), and the note on its own line. Writes nothing for
/// an absent provenance, so a judgment without one reads as it always did.
fn write_provenance(o: &mut String, p: &rvl_triage::Provenance, color: bool) {
    if p.is_empty() {
        return;
    }
    let mut from = p.source_kind.clone();
    if !p.source_refs.is_empty() {
        if !from.is_empty() {
            from.push(' ');
        }
        from.push_str(&p.source_refs.join(", "));
    }
    let _ = write!(o, "  {}:", paint("authored from", "1", color));
    if !from.is_empty() {
        let _ = write!(o, " {from}");
    }
    let _ = writeln!(o);
    if !p.source_note.is_empty() {
        let _ = writeln!(o, "    {}", p.source_note);
    }
}

/// Render a default-bound duration the way a human writes it: `600s`, `1.5s`,
/// `5m` when the seconds divide evenly into whole minutes. Kept in the display
/// layer because it is a wording decision, not spec data — the spec carries a
/// number.
fn humanize_seconds(seconds: f64) -> String {
    if seconds >= 60.0 && (seconds % 60.0).abs() < f64::EPSILON {
        let m = seconds / 60.0;
        return format!("{}s ({}m)", trim_float(seconds), trim_float(m));
    }
    format!("{}s", trim_float(seconds))
}

/// `600.0` -> `600`, `1.5` -> `1.5`. A trailing `.0` in a sentence reads like
/// a machine wrote it.
fn trim_float(v: f64) -> String {
    if v.fract().abs() < f64::EPSILON {
        format!("{}", v.trunc() as i64)
    } else {
        format!("{v}")
    }
}

/// Turn a propagation reason into a sentence a human can act on, keyed on the
/// call class and the raw reason. The propagation layer's reason
/// strings are a load-bearing CONTRACT — coverage bucketing string-matches
/// "no spec" / "truncated" / "depends" on the finding's own `reason` field —
/// so this rewrite happens ONLY at display assembly and never mutates that
/// field. The reliability specs for these client classes all bound a call in
/// TIME (a timeout, deadline, or context), so the missing thing is named as
/// such rather than as an abstract "bound".
///
/// The sentence must never assert more than the evidence supports.
/// The search establishes facts about the USER'S CODE; what
/// the library does with no explicit bound is a fact about the LIBRARY, and
/// the only place that fact can live is the spec. So `default_bound` is an
/// input here and the wording is a FUNCTION of it rather than a fixed string:
/// unknown says only what was verified, [`DefaultBound::None`] licenses the
/// strong "can hang indefinitely" claim, and [`DefaultBound::Seconds`] names
/// the fallback the call actually relies on.
///
/// A spec that measures the default per version gives
/// [`LibraryDefault::NotMeasured`] when nothing is measured for the version
/// the repository locks, and the sentence says so, naming what it found.
pub fn humanize_bound_reason(
    class: &str,
    method: &str,
    reason: &str,
    default_bound: impl Into<LibraryDefault>,
) -> String {
    let default_bound = match default_bound.into() {
        LibraryDefault::Known(bound) => bound,
        LibraryDefault::NotMeasured { package, locked } => {
            return not_measured_reason(class, method, reason, &package, &locked)
        }
    };
    let call = format!("{class}.{method}");
    if reason == "no bound anywhere and the search was complete" {
        // What the SEARCH established, and nothing beyond it: there is no
        // explicit bound in this repository. Whether the call can then run
        // forever is a fact about the LIBRARY, and only the spec knows it.
        let verified = format!(
            "{call} has no timeout or deadline — not at the call, not on a client or session it is built from, \
             and not anywhere up the call chain"
        );
        match default_bound {
            // Nobody established what the library does with no explicit
            // bound, so the sentence stops at the verified half.
            DefaultBound::Unknown => {
                format!("{verified}; nothing in this repository bounds how long it can run")
            }
            // The spec says the library ships no default. NOW the strong
            // claim is evidence-backed.
            DefaultBound::None => {
                format!("{verified}, and {class} applies no default of its own; it can hang indefinitely")
            }
            // The library does bound it, which is still worth surfacing: a
            // multi-minute SDK default in a request path holds the worker for
            // that long before it ever returns.
            DefaultBound::Seconds {
                seconds,
                attempts: 1,
            } => format!(
                "{verified}, so it falls back to the {class} default of {}, \
                 which is usually far too long for a request path",
                humanize_seconds(seconds)
            ),
            // A library that retries by default multiplies the wait, and the
            // total is what holds the worker.
            DefaultBound::Seconds { seconds, attempts } => format!(
                "{verified}, so it falls back to the {class} default of {} per attempt, \
                 and the library makes {attempts} attempts by default, so it can wait about {} \
                 in all, which is usually far too long for a request path",
                humanize_seconds(seconds),
                humanize_seconds(seconds * f64::from(attempts))
            ),
        }
    } else if reason == "no bound found and the search was truncated" {
        format!(
            "{call}: no timeout found, but the search hit its depth budget before the chain was exhausted — \
             raise retrieval depth to decide it"
        )
    } else if let Some(detail) = reason.strip_prefix("only phase bounds: ") {
        format!(
            "{call} bounds only the connection phase ({detail}); the response read is still unbounded and can hang"
        )
    } else if reason == "the timeout argument's value did not resolve, and this API has values that mean no bound" {
        format!(
            "{call} passes a timeout whose value could not be resolved, and some values of it (None, 0) mean no bound — \
             confirm the value at the call site"
        )
    } else {
        // Unknown reason shape: fall back to the class plus the raw reason,
        // so a new propagation reason degrades to today's output, never to a
        // blank line.
        format!("{call} — {reason}")
    }
}

/// What a finding may say about the library's own default.
#[derive(Debug, Clone, PartialEq)]
pub enum LibraryDefault {
    /// An unversioned spec's value, or the entry for the locked version.
    Known(DefaultBound),
    /// The spec measures the default per version, and none is measured for
    /// the version the repository locks.
    NotMeasured {
        package: String,
        locked: LockedVersion,
    },
}

impl From<DefaultBound> for LibraryDefault {
    fn from(bound: DefaultBound) -> Self {
        LibraryDefault::Known(bound)
    }
}

/// [`humanize_bound_reason`] when the default is not measured for the locked
/// version: the sentence of an unknown default, plus which package and version
/// it found. Another version's value is never shown.
fn not_measured_reason(
    class: &str,
    method: &str,
    reason: &str,
    package: &str,
    locked: &LockedVersion,
) -> String {
    let base = humanize_bound_reason(class, method, reason, DefaultBound::Unknown);
    if reason != "no bound anywhere and the search was complete" {
        return base;
    }
    let package = if package == "std" {
        "the standard library"
    } else {
        package
    };
    match locked {
        LockedVersion::One(v) => format!(
            "{base}; the {class} default is not measured for this version ({package} {v})"
        ),
        LockedVersion::Unknown => format!(
            "{base}; the {class} default is not measured for this version ({package}, version unknown)"
        ),
        LockedVersion::Several(vs) => format!(
            "{base}; the repository locks more than one version of {package} ({}), \
             so no {class} default is applied",
            vs.join(", ")
        ),
    }
}

#[cfg(test)]
mod by_design_coverage_tests {
    use super::*;

    fn cov(by_design: usize, classes: &[&str]) -> Coverage {
        Coverage {
            resolved: 10,
            total: 10,
            by_design,
            by_design_classes: classes.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    /// a suppressed class must still be ACCOUNTED FOR. The
    /// coverage line is where the count and the identities live, so a reader
    /// who disagrees with the by-design call can see it and say so.
    #[test]
    fn the_coverage_line_names_the_suppressed_classes() {
        let out = render_ladder(
            &[],
            cov(
                4,
                &[
                    "sys.stdout.write (stream write)",
                    "uvicorn.run (server main loop)",
                ],
            ),
            None,
            "0.1s",
            false,
        );
        assert!(out.contains("4 sites block by design"), "{out}");
        assert!(out.contains("uvicorn.run (server main loop)"), "{out}");
        assert!(out.contains("sys.stdout.write (stream write)"), "{out}");
        assert!(out.contains("no deadline is expected"), "{out}");
    }

    #[test]
    fn one_site_reads_as_one_site() {
        let out = render_ladder(
            &[],
            cov(1, &["uvicorn.run (server main loop)"]),
            None,
            "0.1s",
            false,
        );
        assert!(out.contains("1 site block"), "{out}");
        assert!(!out.contains("1 sites"), "{out}");
    }

    /// Every cache in the fleet predates the field, so the ordinary report
    /// must be untouched: no line, no blank, nothing.
    #[test]
    fn nothing_by_design_prints_nothing() {
        let out = render_ladder(&[], cov(0, &[]), None, "0.1s", false);
        assert!(!out.contains("by design"), "{out}");
    }

    /// A long list is capped, and the remainder is STATED — a silent
    /// truncation would read as "that is all of them".
    #[test]
    fn a_long_list_is_capped_and_says_so() {
        let many: Vec<String> = (0..12)
            .map(|i| format!("c{i}.call (stream write)"))
            .collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let out = render_ladder(&[], cov(30, &refs), None, "0.1s", false);
        assert!(out.contains("(+4 more)"), "{out}");
    }
}

#[cfg(test)]
mod empty_api_corpus_tests {
    use super::*;

    #[test]
    fn the_coverage_block_names_the_empty_corpus() {
        let cov = Coverage {
            resolved: 0,
            total: 7,
            abstain_no_spec: 7,
            empty_api_corpus: true,
            ..Default::default()
        };
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(out.contains("0/7 API surfaces resolved"), "{out}");
        assert!(out.contains("0 API specs"), "{out}");
        assert!(out.contains("commercial"), "{out}");
        assert!(out.contains("sync"), "{out}");
    }

    /// Every populated cache, and every OSS-only install, renders exactly as
    /// before: no line, nothing.
    #[test]
    fn a_populated_corpus_prints_nothing_extra() {
        let cov = Coverage {
            resolved: 5,
            total: 7,
            abstain_no_spec: 2,
            ..Default::default()
        };
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(!out.contains("0 API specs"), "{out}");
    }
}

#[cfg(test)]
mod structure_coverage_tests {
    use super::*;

    /// The ladder shows structure VIOLATIONS only, so COVERAGE is where the
    /// satisfied and abstained controls stay visible.
    #[test]
    fn the_coverage_block_summarizes_the_structure_lane() {
        let structure = StructureCoverage::from_verdicts(
            [
                "violates",
                "satisfies",
                "satisfies",
                "abstain",
                "not_applicable",
                "abstain",
            ]
            .into_iter(),
        );
        assert_eq!(
            structure,
            Some(StructureCoverage {
                violates: 1,
                satisfies: 2,
                abstain: 2,
                not_applicable: 1,
            })
        );
        let cov = Coverage {
            structure,
            ..Default::default()
        };
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(
            out.contains(
                "  structure: 6 repo controls \u{2014} 1 violates \u{00b7} 2 satisfied \u{00b7} \
                 2 abstain \u{00b7} 1 not applicable"
            ),
            "{out}"
        );
    }

    #[test]
    fn a_scan_without_the_structure_lane_renders_no_structure_line() {
        assert_eq!(StructureCoverage::from_verdicts(std::iter::empty()), None);
        let out = render_ladder(&[], Coverage::default(), None, "0.1s", false);
        assert!(!out.contains("structure:"), "{out}");
    }
}

#[cfg(test)]
mod humanize_tests {
    use super::*;

    const COMPLETE: &str = "no bound anywhere and the search was complete";

    #[test]
    fn bound_reasons_read_as_english_and_name_the_missing_thing() {
        let s = humanize_bound_reason("subprocess", "run", COMPLETE, DefaultBound::Unknown);
        assert!(s.contains("subprocess.run"), "{s}");
        assert!(s.contains("no timeout or deadline"), "{s}");
        // The raw engine phrase must not survive to the user.
        assert!(!s.contains("the search was complete"), "{s}");

        let p = humanize_bound_reason(
            "pgxpool.Pool",
            "Query",
            "only phase bounds: connect_timeout=5s",
            DefaultBound::Unknown,
        );
        assert!(p.contains("connection phase"), "{p}");
        assert!(p.contains("connect_timeout=5s"), "{p}");
        assert!(p.contains("response read is still unbounded"), "{p}");

        // Unknown reasons degrade to class + raw reason, never a blank.
        let u = humanize_bound_reason("x.Y", "z", "some novel reason", DefaultBound::Unknown);
        assert_eq!(u, "x.Y.z — some novel reason");
    }

    /// The bug: the tool asserted a LIBRARY fact it never
    /// checked. With no default-bound data the sentence must stop at what the
    /// search verified about the user's code.
    #[test]
    fn an_unknown_default_never_claims_the_library_hangs() {
        let s = humanize_bound_reason("openai.OpenAI", "create", COMPLETE, DefaultBound::Unknown);
        assert!(
            !s.contains("hang indefinitely"),
            "a claim about the library with no evidence for it: {s}"
        );
        assert_eq!(
            s,
            "openai.OpenAI.create has no timeout or deadline — not at the call, not on a client \
             or session it is built from, and not anywhere up the call chain; nothing in this \
             repository bounds how long it can run"
        );
    }

    /// `requests` really does default to `None`. Once the spec SAYS so, the
    /// strong claim is evidenced and must come back.
    #[test]
    fn a_spec_declaring_no_default_earns_the_strong_claim() {
        let s = humanize_bound_reason("requests", "get", COMPLETE, DefaultBound::None);
        assert_eq!(
            s,
            "requests.get has no timeout or deadline — not at the call, not on a client or \
             session it is built from, and not anywhere up the call chain, and requests applies \
             no default of its own; it can hang indefinitely"
        );
    }

    fn not_measured(package: &str, locked: LockedVersion) -> LibraryDefault {
        LibraryDefault::NotMeasured {
            package: package.into(),
            locked,
        }
    }

    /// A default measured for another version is not shown: the sentence is
    /// the unknown one, and names the package and version it found.
    #[test]
    fn a_default_not_measured_for_the_locked_version_names_what_was_found() {
        let unknown =
            humanize_bound_reason("sdk.Client", "create", COMPLETE, DefaultBound::Unknown);
        let s = humanize_bound_reason(
            "sdk.Client",
            "create",
            COMPLETE,
            not_measured("sdk", LockedVersion::One("3.1.1".into())),
        );
        assert_eq!(
            s,
            format!(
                "{unknown}; the sdk.Client default is not measured for this version (sdk 3.1.1)"
            )
        );
        assert!(!s.contains("falls back"), "{s}");

        let s = humanize_bound_reason(
            "sdk.Client",
            "create",
            COMPLETE,
            not_measured("sdk", LockedVersion::Unknown),
        );
        assert!(
            s.ends_with("not measured for this version (sdk, version unknown)"),
            "{s}"
        );

        let s = humanize_bound_reason(
            "subprocess",
            "run",
            COMPLETE,
            not_measured("std", LockedVersion::One("3.13".into())),
        );
        assert!(
            s.ends_with("not measured for this version (the standard library 3.13)"),
            "{s}"
        );
    }

    #[test]
    fn two_locked_versions_apply_neither_default() {
        let s = humanize_bound_reason(
            "sdk.Client",
            "create",
            COMPLETE,
            not_measured(
                "sdk",
                LockedVersion::Several(vec!["3.1.0".into(), "3.2.0".into()]),
            ),
        );
        assert!(
            s.ends_with(
                "the repository locks more than one version of sdk (3.1.0, 3.2.0), \
                 so no sdk.Client default is applied"
            ),
            "{s}"
        );
        assert!(
            !s.contains("falls back") && !s.contains("indefinitely"),
            "{s}"
        );
    }

    /// Only the sentence about a call with no bound speaks of the default.
    #[test]
    fn other_reasons_ignore_the_version() {
        let reason = "no bound found and the search was truncated";
        assert_eq!(
            humanize_bound_reason(
                "sdk.Client",
                "create",
                reason,
                not_measured("sdk", LockedVersion::Unknown)
            ),
            humanize_bound_reason("sdk.Client", "create", reason, DefaultBound::Unknown)
        );
    }

    /// openai 3.1.0 / anthropic 0.122.0 ship a 600s read timeout. The call is
    /// bounded, and the honest finding is the one about the fallback's length.
    #[test]
    fn a_declared_default_names_the_fallback_the_call_relies_on() {
        let s = humanize_bound_reason(
            "openai.OpenAI",
            "create",
            COMPLETE,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 1,
            },
        );
        assert_eq!(
            s,
            "openai.OpenAI.create has no timeout or deadline — not at the call, not on a client \
             or session it is built from, and not anywhere up the call chain, so it falls back \
             to the openai.OpenAI default of 600s (10m), which is usually far too long for a \
             request path"
        );
        assert!(!s.contains("hang indefinitely"), "{s}");
    }

    /// A library that retries by default can wait several times its
    /// per-attempt default; the sentence names both figures.
    #[test]
    fn a_default_with_several_attempts_states_the_total_wait() {
        let s = humanize_bound_reason(
            "acme.Client",
            "send",
            COMPLETE,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 3,
            },
        );
        assert_eq!(
            s,
            "acme.Client.send has no timeout or deadline — not at the call, not on a client \
             or session it is built from, and not anywhere up the call chain, so it falls back \
             to the acme.Client default of 600s (10m) per attempt, and the library makes 3 \
             attempts by default, so it can wait about 1800s (30m) in all, which is usually \
             far too long for a request path"
        );
    }

    #[test]
    fn sub_minute_and_fractional_defaults_read_naturally() {
        assert_eq!(humanize_seconds(5.0), "5s");
        assert_eq!(humanize_seconds(1.5), "1.5s");
        assert_eq!(humanize_seconds(600.0), "600s (10m)");
        assert_eq!(humanize_seconds(90.0), "90s");
    }
}

#[cfg(test)]
mod budget_cut_tests {
    use super::*;

    fn partly_read(unread_fails: bool) -> Coverage {
        Coverage {
            resolved: 3,
            total: 3,
            degraded_note: Some("go: timed out".into()),
            budget_cut: true,
            unread_fails,
            ..Default::default()
        }
    }

    /// Sites were read before the budget ran out, the rest were not: the
    /// incremental gate exits nonzero and the verdict line says why.
    #[test]
    fn a_partly_read_incremental_pass_is_unread_and_not_clean() {
        let cov = partly_read(true);
        assert!(!cov.nothing_scanned());
        assert!(cov.unread_exit());
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(out.contains("NOT CLEAN"), "{out}");
        assert!(out.contains("scan budget ran out"), "{out}");
        assert!(!out.contains("commit clean"), "{out}");
    }

    /// A hook scan that read its code and then ran past its budget fails open,
    /// is not clean, and names the step that ran over.
    #[test]
    fn a_hook_scan_past_its_budget_names_the_step() {
        let cov = Coverage {
            resolved: 3,
            total: 3,
            budget_cut: true,
            budget_ran_over: Some("agent adjudication".into()),
            ..Default::default()
        };
        assert!(!cov.unread_exit());
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(out.contains("NOT CLEAN"), "{out}");
        assert!(out.contains("in agent adjudication"), "{out}");
        assert!(!out.contains("commit clean"), "{out}");
    }

    /// A full scan that read some languages and not others names the unread
    /// ones on the verdict line, and still fails open.
    #[test]
    fn a_full_scan_with_an_unread_language_names_it_and_is_not_clean() {
        let cov = Coverage {
            resolved: 1,
            total: 1,
            unread_langs: vec!["TypeScript".into(), "Java".into()],
            ..Default::default()
        };
        assert!(!cov.unread_exit());
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(
            out.contains("NOT CLEAN \u{2014} TypeScript, Java not scanned"),
            "{out}"
        );
        assert!(out.contains("rvl fails open"), "{out}");
        assert!(!out.contains("commit clean"), "{out}");
    }

    /// Languages whose helper is not installed are named on the verdict line,
    /// one or several, with neither "clean" nor NOT CLEAN; the exit is unchanged.
    #[test]
    fn languages_without_a_helper_are_named_and_neither_clean_nor_not_clean() {
        let one = Coverage {
            resolved: 1,
            total: 1,
            not_installed_langs: vec!["C#".into()],
            unread_fails: true,
            ..Default::default()
        };
        assert!(!one.unread_exit());
        let out = render_ladder(&[], one, None, "0.1s", false);
        assert!(
            out.contains(
                "\u{26a0} 0 advisory \u{00b7} C# not checked: helper not installed \
                 (install command under COVERAGE)"
            ),
            "{out}"
        );
        let two = Coverage {
            resolved: 1,
            total: 1,
            not_installed_langs: vec!["C#".into(), "Java".into()],
            ..Default::default()
        };
        let out = render_ladder(&[], two, None, "0.1s", false);
        assert!(
            out.contains(
                "C#, Java not checked: helpers not installed (install commands under COVERAGE)"
            ),
            "{out}"
        );
        assert!(
            !out.contains("NOT CLEAN") && !out.contains("clean"),
            "{out}"
        );
    }

    /// A failure beside a missing helper decides the verdict, and the missing
    /// one is still named as not installed.
    #[test]
    fn a_failed_language_decides_and_the_missing_helper_is_still_named() {
        let cov = Coverage {
            resolved: 1,
            total: 1,
            unread_langs: vec!["TypeScript".into()],
            not_installed_langs: vec!["C#".into()],
            ..Default::default()
        };
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(
            out.contains(
                "NOT CLEAN \u{2014} TypeScript not scanned (see COVERAGE); C# not checked: \
                 helper not installed"
            ),
            "{out}"
        );
    }

    /// A file a helper could not read keeps the verdict from saying clean,
    /// and the scan still fails open. A C/C++ unit read in part does not.
    #[test]
    fn a_scan_with_an_unread_file_is_not_clean() {
        let unread = |unread| Coverage {
            resolved: 1,
            total: 1,
            parse_incomplete: vec![ParseIncomplete {
                lang: "Python".into(),
                count: 1,
                paths: vec!["svc/broken.py".into()],
                unread,
            }],
            ..Default::default()
        };
        let out = render_ladder(&[], unread(true), None, "0.1s", false);
        assert!(
            out.contains("\u{26a0} 0 advisory \u{00b7} NOT CLEAN \u{2014} 1 file not read"),
            "{out}"
        );
        assert!(out.contains("rvl fails open"), "{out}");
        assert!(!out.contains("commit clean"), "{out}");
        let out = render_ladder(&[], unread(false), None, "0.1s", false);
        assert!(out.contains("commit clean"), "{out}");
    }

    /// The full scan still fails open, but does not call the result clean.
    #[test]
    fn a_partly_read_full_scan_fails_open_and_is_not_clean() {
        let cov = partly_read(false);
        assert!(!cov.unread_exit());
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(out.contains("NOT CLEAN"), "{out}");
        assert!(out.contains("rvl fails open"), "{out}");
        assert!(!out.contains("commit clean"), "{out}");
    }
}
