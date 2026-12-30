//! Shared types for the reliability scanner.
//!
//! These mirror the JSON contract the per-language retrievers already emit
//! (`tools/goindex`, `tools/pyindex`), deliberately field-for-field. The
//! contract is the boundary that keeps the architecture honest: retrievers
//! emit SOURCE and structural facts, never verdicts, so adding a language
//! costs compiler-frontend work and no reliability judgement.

pub mod authoring;
pub mod civil;
pub mod flag;
pub mod redact;
pub mod walk;

use serde::{Deserialize, Serialize};

/// Semver comparison shared by every surface that reports version drift:
/// plugin content (`rvl-skills`) and the CLI update nag (`rvl-data`). It
/// lives in this leaf crate for the same reason [`BIN`] does — so both can
/// reach it without one depending on the other, and so the two surfaces can
/// never disagree about what "newer" means.
pub mod semver;

/// The binary name used in user-facing hints ("run 'rvl login'").
/// Flipped from "rvlscan" to "rvl" at the v1.0.0 cutover.
///
/// It lives in this leaf crate, not in `rvl-data`, so that every crate that
/// prints a hint can reach it without taking a dependency on the data
/// commands. `rvl_data::BIN` re-exports it, so the ~57 existing call sites
/// are unaffected. Never hardcode the name at a call site: a hardcoded name
/// is what made the rename a 341-site sweep instead of a one-line change.
pub const BIN: &str = "rvl";

/// The longest finding title the server accepts, in bytes: it refuses a
/// whole report upload when one title is longer. Counted in bytes, which is
/// never fewer than characters. A title names the count and the problem; a
/// list of paths, keys or names goes in the finding's detail, so a title
/// never needs cutting to fit.
pub const MAX_FINDING_TITLE_BYTES: usize = 500;

/// The packet contract version this consumer understands. It MUST agree with
/// the emitters' constants (goindex `PacketSchema`, pyindex `PACKET_SCHEMA`,
/// tsindex `PACKET_SCHEMA`); each helper prints its version via
/// `--packet-schema` so a consumer can negotiate before paying for a load.
///
/// v2 adds `const_args` (constant-valued arguments at the call site) and
/// `macro_expansion` (per-site macro flag; C/C++ mechanical, other languages
/// false/absent). v2 is a strict superset of v1: every v1 record parses as v2
/// with the new fields defaulted, so v1 streams remain readable.
///
/// `site_kind` (G4) rides the v2 train WITHOUT a version bump: v2
/// is unreleased, and the field is additive with a carrying default (absent =
/// classic G1 call site), so every existing stream parses unchanged.
pub const PACKET_SCHEMA: u32 = 2;

/// The `site_kind` value stamped on emission-point packets (G4): log
/// statements, span/trace instrumentation, and error-handling sites. An empty
/// `site_kind` remains the classic G1 client-call site.
pub const SITE_KIND_EMISSION: &str = "emission_point";

/// The `const_args` entry name carrying an emission aggregate's category
/// (`log` | `trace` | `error_capture`). Emission packets are AGGREGATES — one
/// per (enclosing function, framework, category), never one per log line —
/// and the category and count ride `const_args` (with `how: "aggregate"`)
/// rather than new fields, keeping the addition to the v2 train minimal.
pub const CONST_ARG_EMISSION_CATEGORY: &str = "emission_category";

/// The `const_args` entry name carrying how many emission calls the aggregate
/// stands for. Log statements are the highest-volume site class in any
/// codebase; the count is the volume-control contract (a large backend repo
/// must not produce tens of thousands of emission Sites).
pub const CONST_ARG_EMISSION_COUNT: &str = "emission_count";

/// The `site_kind` stamped on an unsized-construction packet: an object that
/// takes a bound (a connection pool, a queue, a cache, a whole-body read) was
/// built at this site. One packet per construction. Retrieval only: the
/// packet lists the setters and options OBSERVED in the constructing
/// function, and a `ConstructionBoundSpec` says which of them is a bound.
pub const SITE_KIND_UNSIZED: &str = "unsized_construction";

/// The `const_args` entry name carrying an unsized construction's class
/// (`pool` | `queue` | `cache` | `read`), with `how: "aggregate"` like the
/// emission entries.
pub const CONST_ARG_BOUND_CLASS: &str = "bound_class";

/// The `const_args` entry name present when the constructed value leaves the
/// constructing function (it is returned, or was never given a local name),
/// so a setter may run where the retriever did not look.
pub const CONST_ARG_BOUND_ESCAPES: &str = "bound_escapes";

/// The `const_args` entry name present when the retriever could not see
/// every option the constructor was given (`Queue(**opts)`). A bound may be
/// among the ones it could not see.
pub const CONST_ARG_BOUND_OPAQUE: &str = "bound_opaque";

/// The `const_args` entry name present when a call passes options the
/// retriever could not read (`requests.get(url, **options)`). An option the
/// packet does not list may be among them.
pub const CONST_ARG_OPTIONS_OPAQUE: &str = "options_opaque";

/// [`ConstArg::how`] on a bound observation whose value is a NAME, not a
/// value (`db.SetMaxOpenConns(cfg.Max)`). The bound is set; what it is set to
/// is not known and is never resolved.
pub const BOUND_HOW_NAME: &str = "name";

/// [`ConstArg::how`] on a bound observation made on the same TYPE elsewhere
/// in the repository, emitted only for a value that escapes. Like
/// [`CONSTRUCTION_SCOPE_TYPE`], it may evidence an abstention, never a pass.
pub const BOUND_HOW_TYPE: &str = "type";

/// The `site_kind` stamped on a protective-site packet: a call where an
/// in-code protective mechanism decides whether work proceeds (a rate
/// limiter's `Allow` or `Wait`). One packet per call, with the enclosing
/// function, where the branch that refuses the work is. Retrieval only: no
/// lane judges it, and the scan reports it as `protective_sites`.
pub const SITE_KIND_PROTECTIVE: &str = "protective_site";

/// The `const_args` entry name carrying a protective site's mechanism
/// (`rate_limit`), with `how: "aggregate"`.
pub const CONST_ARG_PROTECTIVE_MECHANISM: &str = "protective_mechanism";

fn null_as_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// A source text with its credential values redacted (see [`redact`]).
fn redacted<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let s: String = null_as_default(d)?;
    Ok(match redact::redact(&s) {
        std::borrow::Cow::Owned(r) => r,
        std::borrow::Cow::Borrowed(_) => s,
    })
}

/// Constant arguments with their credential values redacted.
fn redacted_const_args<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<ConstArg>, D::Error> {
    let mut args: Vec<ConstArg> = null_as_default(d)?;
    for a in &mut args {
        a.value = redact::redact_value(&a.name, &a.value);
    }
    Ok(args)
}

/// A verdict about one call site.
///
/// `NotApplicable` is not a flavour of `Satisfies`. A site that performs no
/// blocking I/O was never a candidate, and folding the two together teaches
/// downstream that in-memory lookups are compliant I/O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Violates,
    Satisfies,
    Abstain,
    NotApplicable,
}

impl Verdict {
    pub fn is_decided(self) -> bool {
        matches!(self, Verdict::Violates | Verdict::Satisfies)
    }
    /// Whether the scanner reached a conclusion for this site: a bounded or
    /// unbounded blocking call, OR a non-blocking one (`NotApplicable`). This is
    /// the human-facing "resolved" notion, broader than `is_decided` (which is
    /// blocking-only for the eval/precision report). A non-blocking call the
    /// spec resolved is handled, not an abstention, so it belongs here.
    pub fn is_resolved(self) -> bool {
        matches!(
            self,
            Verdict::Violates | Verdict::Satisfies | Verdict::NotApplicable
        )
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Violates => "violates",
            Verdict::Satisfies => "satisfies",
            Verdict::Abstain => "abstain",
            Verdict::NotApplicable => "not_applicable",
        }
    }
}

/// A constant-valued argument observed at a call site (schema v2).
///
/// This is RETRIEVAL: the emitter reports that an argument's value is knowable
/// without running the program, and how it was determined. What the value MEANS
/// (CURLOPT_TIMEOUT vs CURLOPT_URL, timeout=0 as "no timeout") is library
/// knowledge and belongs to the spec layer. Emitters resolve only literals and
/// cheaply-resolvable named constants — no deep constant propagation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConstArg {
    /// Zero-based position of the argument at the call site as written.
    #[serde(default)]
    pub index: u32,
    /// Keyword/parameter name when the language surface provides one
    /// (`timeout=5` in Python), `""` for purely positional arguments.
    #[serde(default)]
    pub name: String,
    /// Source-level rendering of the resolved value (language-specific:
    /// `"5"`, `"'x'"`, `"2000000000"` for a folded Go constant expression).
    #[serde(default)]
    pub value: String,
    /// How the value was determined: `"literal"` for a literal token at the
    /// call, `"named_constant"` for a resolved constant reference or folded
    /// constant expression. A string, not an enum, so a future emitter adding
    /// a mechanism degrades to an unrecognized label rather than a parse
    /// failure.
    #[serde(default)]
    pub how: String,
}

/// A piece of retrieved source with enough provenance to cite it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Snippet {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: u32,
    #[serde(default)]
    pub symbol: String,
    #[serde(default, deserialize_with = "redacted")]
    pub source: String,
}

/// A function the upward walk stopped at because nothing in the repository
/// calls it. Whether that makes it a genuine program entrypoint is a JUDGEMENT
/// and belongs downstream; these are the structural facts it needs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootFact {
    #[serde(default)]
    pub symbol: String,
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub doc: String,
    #[serde(default)]
    pub exported: bool,
    #[serde(default)]
    pub in_package_main: bool,
    #[serde(default)]
    pub referenced_as_value: u32,
    /// Python's dominant indirect-invocation idiom. Raw source, unclassified.
    #[serde(default, deserialize_with = "null_as_default")]
    pub decorators: Vec<String>,
}

/// What the retriever looked at and what it had to leave out. Metadata about
/// the SEARCH, never a claim about the code. This is what licenses reasoning
/// from absence: a complete walk that found no deadline is evidence, a
/// truncated one is not.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Provenance {
    #[serde(default)]
    pub callers_total: u32,
    #[serde(default)]
    pub callers_included: u32,
    #[serde(default)]
    pub callees_total: u32,
    #[serde(default)]
    pub callees_included: u32,
    #[serde(default)]
    pub ancestry_depth_searched: u32,
    #[serde(default, deserialize_with = "null_as_default")]
    pub chain_roots: Vec<RootFact>,
    #[serde(default)]
    pub hit_depth_cap: bool,
    #[serde(default)]
    pub hit_caller_budget: bool,
    #[serde(default)]
    pub client_type_resolved: bool,
    /// The called function or method is declared inside the scanned
    /// repository, so the surface is the repository's own code and not an API
    /// other repositories share. A dependency method reached through a
    /// repository type (promoted from an embedded field, inherited from a
    /// dependency superclass) is NOT in the repository. Absent means the
    /// retriever did not say, which is read as false. Additive within the v2
    /// packet train.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub api_in_repo: bool,
    /// Go only: the repository's own method this call goes through, which
    /// hands it on to the library call the site names (`pkg.Type.Method`).
    /// Absent when the call is made directly. Additive within the v2 packet
    /// train.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapper: Option<String>,
    /// Python only: how many definitions the callee name matched. Ambiguity is
    /// the normal case without static types, so it is reported rather than
    /// silently inherited.
    #[serde(default)]
    pub callee_candidates: u32,

    /// The context question, counted over the WHOLE traced ancestry rather
    /// than the budget-limited slice that gets emitted.
    #[serde(default)]
    pub ancestors_traced: u32,
    #[serde(default)]
    pub ancestors_with_deadline: u32,
    #[serde(default)]
    pub enclosing_takes_context: bool,
    /// Direct callers resolved by DATAFLOW: how many pass a ctx traced to a
    /// context.WithTimeout, out of how many were checked. Unlike
    /// ancestors_with_deadline, this asks whether the ctx ARRIVING here is
    /// bounded rather than whether the caller's body mentions a deadline
    /// anywhere, which main() does in almost every Go program.
    #[serde(default)]
    pub direct_callers: u32,
    #[serde(default)]
    pub direct_callers_passing_bounded_ctx: u32,
}

/// What the traced ancestry says about the context reaching a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtxEvidence {
    /// Every traced path establishes a deadline first.
    AllBounded,
    /// Some paths do and some do not: the unbounded ones are real exposure.
    Mixed { bounded: u32, total: u32 },
    /// No traced path establishes one.
    NoneBounded,
    /// Nothing was traced, so the ancestry says nothing either way.
    Unknown,
}

impl Provenance {
    /// True when the search ended by exhausting the graph rather than by
    /// running out of budget. Only then does "no bound found" mean "no bound".
    pub fn complete(&self) -> bool {
        !self.hit_depth_cap && !self.hit_caller_budget
    }

    /// What DATAFLOW says about the ctx arriving at this call. Uses the direct
    /// callers only: tracing a ctx through many frames needs interprocedural
    /// summaries, whereas one hop is where the evidence is and is sound.
    pub fn ctx_evidence(&self) -> CtxEvidence {
        if self.direct_callers == 0 {
            return CtxEvidence::Unknown;
        }
        if self.direct_callers_passing_bounded_ctx == 0 {
            CtxEvidence::NoneBounded
        } else if self.direct_callers_passing_bounded_ctx == self.direct_callers {
            CtxEvidence::AllBounded
        } else {
            CtxEvidence::Mixed {
                bounded: self.direct_callers_passing_bounded_ctx,
                total: self.direct_callers,
            }
        }
    }
}

/// `client_construction_scope`: the constructions are the values traced to
/// the call's receiver.
pub const CONSTRUCTION_SCOPE_RECEIVER: &str = "receiver";
/// `client_construction_scope`: the receiver was not traced; the
/// constructions are candidates of the same type.
pub const CONSTRUCTION_SCOPE_TYPE: &str = "type";
/// `client_construction_scope`: the receiver was traced to a value built
/// outside the repository (a dependency's call result), so no construction
/// is attached and none can be read.
pub const CONSTRUCTION_SCOPE_UNRESOLVED: &str = "unresolved";

/// One call site plus every piece of source bearing on it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Site {
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub file_path: String,
    #[serde(default)]
    pub line_number: u32,
    #[serde(default)]
    pub symbol: String,
    #[serde(rename = "func", default)]
    pub method: String,
    #[serde(default)]
    pub receiver: String,
    #[serde(default)]
    pub client_type: String,
    /// The framework class the receiver is an instance of, when the retriever
    /// proved one: `django.db.models.Manager` beside the client type
    /// `zerver.models.Message.objects`. Empty when there is none. The server
    /// keys a spec on it, so the spec lookup tries it before `client_type`
    /// ([`Site::spec_types`]). It is not part of the site's identity:
    /// `site_key` and the class key stay on `client_type`. Additive within
    /// the v2 packet train.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub framework_type: String,
    #[serde(default, deserialize_with = "redacted")]
    pub snippet: String,
    #[serde(default, deserialize_with = "redacted")]
    pub enclosing_function_body: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub callers: Vec<Snippet>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub callees: Vec<Snippet>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub client_construction: Vec<Snippet>,
    /// What `client_construction` is. Empty: whatever the retriever attached,
    /// read as it always was. [`CONSTRUCTION_SCOPE_RECEIVER`]: the values
    /// traced to this call's receiver, possibly none. [`CONSTRUCTION_SCOPE_TYPE`]:
    /// the receiver was not traced, so these are constructions of the same
    /// type found elsewhere, which may evidence an abstention but never a
    /// pass. [`CONSTRUCTION_SCOPE_UNRESOLVED`]: the receiver is a value built
    /// outside the repository; nothing is attached, and the site abstains
    /// unless something else bounds the call. Additive within the v2 packet
    /// train.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub client_construction_scope: String,
    #[serde(default)]
    pub provenance: Provenance,
    #[serde(default)]
    pub lang: String,
    /// Present on the repo-scoped record that rides in the same stream.
    /// Skipped when absent so a Site serialized by an in-workspace emitter
    /// (rustindex) matches the sibling helpers' wire shape exactly — G1
    /// records carry no `kind` field at all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The contract version the emitter stamped on this record (0 when the
    /// stream predates stamping). `parse_stream` refuses records stamped with
    /// a version newer than [`PACKET_SCHEMA`].
    #[serde(default)]
    pub packet_schema: u32,
    /// Schema v2: constant-valued arguments observed at this call site.
    /// Evidence, never a verdict — the libcurl/POSIX discrimination lives in
    /// enum constants like CURLOPT_TIMEOUT, and the TS pool-timeout precision
    /// fix needed exactly this shape.
    #[serde(default, deserialize_with = "redacted_const_args")]
    pub const_args: Vec<ConstArg>,
    /// Schema v2: whether this site sits inside a macro expansion. Mechanical
    /// for C/C++ (expansion locations); other languages emit false/absent.
    #[serde(default)]
    pub macro_expansion: bool,
    /// Which KIND of site this record inventories. Empty (the default) is the
    /// classic G1 client-call site every existing emitter produces, so v1/v2
    /// G1 streams parse unchanged — an additive default-carrying field within
    /// the v2 train, deliberately NOT a schema bump. G2+ emitters stamp their
    /// own kind: [`SITE_KIND_SERVER_ENTRY`] for HTTP handler/route/middleware
    /// registrations, `"background_job"` for G3 scheduler/cron
    /// registrations, queue worker handlers, and dispatcher/worker-loop sites,
    /// [`SITE_KIND_EMISSION`] for G4 emission points.
    /// Retrieval only: the retriever reports WHERE the site is;
    /// whether a control governs that kind is spec knowledge
    /// (`ApiSpec::site_kinds`), and each kind is judged by its own lane so G1
    /// specs never fire on a server-entry site or vice versa.
    #[serde(default)]
    pub site_kind: String,
    /// Scope assigned from REPO EVIDENCE rather than from the path alone: a
    /// declaration in the project's own manifest (a hatchling build hook named
    /// by `pyproject.toml`), or a layout fact no path substring can express (a
    /// root-level script nothing in the repo references). Set by the scan
    /// pipeline before propagation; `None` means "no evidence was found, so
    /// the path decides" and is the only state a retriever ever emits.
    ///
    /// Read through [`Site::scope`], never directly: every consumer must get
    /// the same answer, and half of them only hold a `Site`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_override: Option<ScopeClass>,
    /// The condition under which the site runs: that of the innermost `if`
    /// whose branch holds it, as written, and `!(<cond>)` in its else branch
    /// (pyindex: unparsed, `not (<cond>)`, and the test of `X if cond else
    /// Y` too). Empty when no `if` holds it or the retriever does not say;
    /// goindex and pyindex set it on a construction site, so a TLS setting
    /// made under `if opts.Insecure` reads as the user's opt-out. Additive
    /// within the v2 packet train.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub guard: String,
    /// The parameters of the function holding the site that `guard` reads by
    /// bare name (`verify` in `not verify`, not the `o` of `o.Verify`), so a
    /// caller's opt-out can be told from a local's value. Additive.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub guard_params: Vec<String>,
}

/// The `site_kind` a G2 server-entry record carries: an HTTP handler, route,
/// or middleware-chain registration inventoried by a typed retriever.
pub const SITE_KIND_SERVER_ENTRY: &str = "server_entry";

/// The `site_kind` stamped on a misuse-shape packet: a shape that is wrong
/// where it stands, with no call graph needed to see it (an overbroad catch,
/// a discarded error value, a blocking call in an async function, an async
/// call that is never awaited, a retry wait with a constant delay, SQL text
/// built in a query call). Like an emission
/// point it is an AGGREGATE: one packet per (enclosing function, class,
/// identity), with the class and the count in `const_args`. Retrieval only:
/// a `MisuseSpec` says which control a shape violates and which identities
/// are legitimate.
pub const SITE_KIND_MISUSE: &str = "misuse_shape";

/// The `const_args` entry name carrying a misuse shape's class
/// (`overbroad_catch` | `discarded_error` | `sync_over_async` |
/// `blocking_in_async` | `fire_and_forget` | `missing_await` | `retry_shape` |
/// `loop_variable_query` | `sql_concat_in_call` | `print_logging` |
/// `latency_scalar_metric`), with `how: "aggregate"`.
pub const CONST_ARG_MISUSE_CLASS: &str = "misuse_class";

/// The `const_args` entry name carrying how many times the shape occurs in
/// the enclosing function, with `how: "aggregate"`.
pub const CONST_ARG_MISUSE_COUNT: &str = "misuse_count";

impl Site {
    pub fn id(&self) -> String {
        format!("{}:{}", self.file_path, self.line_number)
    }
    /// A classic G1 client-call site (empty `site_kind`, the pre-G4 default).
    pub fn is_call_site(&self) -> bool {
        self.site_kind.is_empty()
    }
    /// A G4 emission-point aggregate (log/trace/error-capture inventory).
    pub fn is_emission_point(&self) -> bool {
        self.site_kind == SITE_KIND_EMISSION
    }
    /// A misuse-shape aggregate (error handling or async misuse), judged by
    /// the misuse lane.
    pub fn is_misuse_shape(&self) -> bool {
        self.site_kind == SITE_KIND_MISUSE
    }
    /// The misuse shape's class, read from the [`CONST_ARG_MISUSE_CLASS`]
    /// entry. `None` on every other kind and on a malformed packet, where the
    /// caller abstains.
    pub fn misuse_class(&self) -> Option<&str> {
        self.const_args
            .iter()
            .find(|a| a.name == CONST_ARG_MISUSE_CLASS)
            .map(|a| a.value.as_str())
    }
    /// How many occurrences the aggregate stands for. An absent or malformed
    /// count reads as 1: the packet itself is one occurrence.
    pub fn misuse_count(&self) -> u32 {
        self.const_args
            .iter()
            .find(|a| a.name == CONST_ARG_MISUSE_COUNT)
            .and_then(|a| a.value.parse().ok())
            .unwrap_or(1)
    }
    /// The emission aggregate's category (`log` | `trace` | `error_capture`),
    /// read from the [`CONST_ARG_EMISSION_CATEGORY`] const-args entry. `None`
    /// on call sites and on malformed emission packets — the caller abstains
    /// rather than guessing a category.
    pub fn emission_category(&self) -> Option<&str> {
        self.const_args
            .iter()
            .find(|a| a.name == CONST_ARG_EMISSION_CATEGORY)
            .map(|a| a.value.as_str())
    }
    /// How many emission calls this aggregate stands for, read from the
    /// [`CONST_ARG_EMISSION_COUNT`] const-args entry. Defaults to 1: an
    /// aggregate exists because at least one emission call did.
    pub fn emission_count(&self) -> u32 {
        self.const_args
            .iter()
            .find(|a| a.name == CONST_ARG_EMISSION_COUNT)
            .and_then(|a| a.value.parse().ok())
            .unwrap_or(1)
    }
    /// An unsized-construction packet (a pool, queue, cache or whole-body
    /// read whose bound the construction-bounds lane judges).
    pub fn is_unsized_construction(&self) -> bool {
        self.site_kind == SITE_KIND_UNSIZED
    }
    /// The construction's class (`pool` | `queue` | `cache` | `read`), read
    /// from the [`CONST_ARG_BOUND_CLASS`] entry. `None` on every other kind
    /// and on a malformed packet, where the caller abstains.
    pub fn bound_class(&self) -> Option<&str> {
        self.const_args
            .iter()
            .find(|a| a.name == CONST_ARG_BOUND_CLASS)
            .map(|a| a.value.as_str())
    }
    /// Whether the constructed value leaves the constructing function: see
    /// [`CONST_ARG_BOUND_ESCAPES`].
    pub fn bound_escapes(&self) -> bool {
        self.const_args
            .iter()
            .any(|a| a.name == CONST_ARG_BOUND_ESCAPES)
    }
    /// Whether some of the constructor's options were not visible to the
    /// retriever: see [`CONST_ARG_BOUND_OPAQUE`].
    pub fn bound_opaque(&self) -> bool {
        self.const_args
            .iter()
            .any(|a| a.name == CONST_ARG_BOUND_OPAQUE)
    }
    /// Whether the call passes options the retriever could not read: see
    /// [`CONST_ARG_OPTIONS_OPAQUE`].
    pub fn options_opaque(&self) -> bool {
        self.const_args
            .iter()
            .any(|a| a.name == CONST_ARG_OPTIONS_OPAQUE)
    }
    /// The setters and options the retriever observed on this construction:
    /// every `const_args` entry that is not one of the lane's own aggregate
    /// entries.
    pub fn bound_observations(&self) -> impl Iterator<Item = &ConstArg> {
        self.const_args.iter().filter(|a| a.how != "aggregate")
    }
    /// A protective-site packet (a rate limiter's decision), reported and
    /// never judged.
    pub fn is_protective_site(&self) -> bool {
        self.site_kind == SITE_KIND_PROTECTIVE
    }
    /// The protective site's mechanism, read from the
    /// [`CONST_ARG_PROTECTIVE_MECHANISM`] entry. `None` on every other kind
    /// and on a malformed packet.
    pub fn protective_mechanism(&self) -> Option<&str> {
        self.const_args
            .iter()
            .find(|a| a.name == CONST_ARG_PROTECTIVE_MECHANISM)
            .map(|a| a.value.as_str())
    }
    /// Unique per site: `file:line:client_type:method`. `id()` (`file:line`) is
    /// NOT unique -- chained calls (`db.selectFrom(...).select(...).execute()`)
    /// put several distinct sites on one line -- so anything that rematches a
    /// verdict back to its site (triage) must key on this, or it grabs the
    /// wrong call and mislabels the finding. Mirrors `rvl_index::site_key`.
    pub fn site_key(&self) -> String {
        format!(
            "{}:{}:{}:{}",
            self.file_path, self.line_number, self.client_type, self.method
        )
    }
    pub fn api_key(&self) -> (String, String) {
        let t = if self.client_type.is_empty() {
            "?".to_string()
        } else {
            self.client_type.clone()
        };
        (t, self.method.clone())
    }
    /// The type names a spec for this site may be keyed on, in lookup order:
    /// the framework type when the retriever proved one, then the client
    /// type (`?` when unresolved, as in [`Site::api_key`]).
    pub fn spec_types(&self) -> impl Iterator<Item = &str> {
        let client = if self.client_type.is_empty() {
            "?"
        } else {
            self.client_type.as_str()
        };
        Some(self.framework_type.as_str())
            .filter(|t| !t.is_empty())
            .into_iter()
            .chain(std::iter::once(client))
    }
    /// Where this site lives. Repo evidence first ([`Site::scope_override`]),
    /// the path second ([`scope_of`]). THE ONLY correct way to ask: reading
    /// `scope_of(&site.file_path)` directly skips the evidence and re-files a
    /// declared build hook as Runtime.
    pub fn scope(&self) -> ScopeClass {
        self.scope_override
            .unwrap_or_else(|| scope_of(&self.file_path))
    }

    /// All source in scope of this site: the enclosing function plus every
    /// retrieved caller and callee. Deadlines are established above and below.
    pub fn scope_source(&self) -> String {
        let mut s = self.enclosing_function_body.clone();
        for c in self.callers.iter().chain(self.callees.iter()) {
            s.push('\n');
            s.push_str(&c.source);
        }
        s
    }
}

/// A mechanical classification of where a site lives, derived from its path and
/// nothing else. This is RETRIEVAL: it reports an observable fact ("this path
/// contains /migrations/"), never a conclusion ("therefore exempt"). Whether a
/// scope is governed by the control is a judgement and lives in a ScopeSpec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeClass {
    Runtime,
    Migration,
    TestSupport,
    DevOnly,
    Backfill,
}

impl ScopeClass {
    pub fn as_str(self) -> &'static str {
        match self {
            ScopeClass::Runtime => "runtime",
            ScopeClass::Migration => "migration",
            ScopeClass::TestSupport => "test_support",
            ScopeClass::DevOnly => "dev_only",
            ScopeClass::Backfill => "backfill",
        }
    }
}

/// Filenames whose meaning is fixed by a tool's SPECIFICATION, not by
/// convention or by where they sit: `setup.py` is setuptools' build script
/// (the legacy PEP 517 entry point, executed by the packaging frontend), and
/// `noxfile.py` is nox's configuration file, read only by the `nox` runner.
/// Neither is importable product code in any project that follows the spec,
/// so an unbounded `subprocess` call in one blocks a BUILD, never a request.
///
/// Deliberately short. Every name here is a name a tool DEFINES; convention
/// alone is not enough, because a false dev_only hides a real finding. Two
/// names that look like they belong and do not:
///   - `tasks.py` — invoke's default, and equally Celery's/RQ's conventional
///     task module. Demoting it would exempt production worker code, which is
///     precisely the surface an unbounded call hurts most.
///   - `hatch_build.py` — a name hatchling only honours when pyproject.toml
///     declares it (see the scan pipeline's `devscope` lane). Undeclared, it
///     is an ordinary module and stays Runtime.
///
/// (`conftest.py`, pytest's fixture module, is already routed to TestSupport.)
const DEV_TOOL_ENTRY_POINTS: &[&str] = &["setup.py", "noxfile.py"];

/// Classify by path. Deliberately crude and deliberately not a verdict: a
/// mis-classification routes a site to the wrong SPEC, where a human can see
/// and correct one answer, rather than silently deciding the site itself.
///
/// Path-only, and therefore blind to anything a manifest declares. Prefer
/// [`Site::scope`], which consults repo evidence first.
pub fn scope_of(path: &str) -> ScopeClass {
    let p = path.to_ascii_lowercase();
    let base = p.rsplit('/').next().unwrap_or(p.as_str()).to_string();
    if p.contains("/migrations/") || p.starts_with("migrations/") || p.contains("/migrate/") {
        ScopeClass::Migration
    } else if p.contains("backfill") {
        ScopeClass::Backfill
    } else if p.contains("/test")
        || p.starts_with("tests/")
        || p.ends_with("_test.go")
        || p.contains("test_")
        || p.ends_with("conftest.py")
        || p.contains("testutils")
        || p.contains("test-utils")
        || p.contains("testsupport")
        || p.contains("test_support")
        || p.contains("/testing/")
        || p.starts_with("testing/")
        // Non-production support material, same severity class as test trees:
        // example/sample configs, fixtures, testdata and docs ship
        // deliberate dummy credentials, so a secret finding in one is advisory,
        // never a blocking gate. Matched broadly — `examples/`, `sample_*`,
        // `/samples/`, `fixtures/`, `testdata/`, `docs/` — because the false
        // positive that motivated this was `examples/sample_configs/…`.
        || p.contains("/examples/")
        || p.starts_with("examples/")
        || p.contains("/sample")
        || p.starts_with("sample")
        || p.contains("/fixtures/")
        || p.starts_with("fixtures/")
        || p.contains("/testdata/")
        || p.starts_with("testdata/")
        || p.contains("/docs/")
        || p.starts_with("docs/")
    {
        ScopeClass::TestSupport
    } else if p.starts_with("scripts/")
        || p.contains("/scripts/")
        || p.starts_with("cmd/")
        || p.contains("/devtools/")
        // Checked LAST, after the test/example guards: a `setup.py` shipped as
        // a packaging fixture under tests/ is test material first.
        || DEV_TOOL_ENTRY_POINTS.contains(&base.as_str())
    {
        ScopeClass::DevOnly
    } else {
        ScopeClass::Runtime
    }
}

/// Repo-scoped construction facts. An `http.Server`'s WriteTimeout bounds a
/// handler but appears in no handler's caller chain, so it is carried forward
/// from here rather than dragged backward into a packet.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ConfigFact {
    #[serde(rename = "type", default)]
    pub type_name: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub fields: Vec<String>,
    /// The subset of `fields` the construction sets to a constant zero.
    /// `http.Client{Timeout: 0}` names Timeout and bounds nothing, so a field
    /// listed here is evidence of no bound. Additive: a helper that does not
    /// evaluate values leaves it empty, and a non-constant value is never
    /// listed (unknown is not zero).
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub zero_fields: Vec<String>,
    /// A config property whose value is a function in the repository that
    /// puts a timeout on every request the client makes (a custom `fetch`):
    /// `symbol` is the property, `file` and `line` the function. The
    /// construction bounds its calls as a set timeout field does, under a
    /// name no spec lists. Additive: left off the wire when empty.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub timeout_via: Vec<Snippet>,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub line: u32,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RepoConfig {
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub constructions: Vec<ConfigFact>,
    /// tsindex's and javaindex's construction facts as they wrote them, one
    /// per construction with its file and line. [`parse_stream`] folds them
    /// into one fact per type in `constructions`, the form bounds are judged
    /// on, and keeps these beside it so the packet index can tell which file
    /// a fact came from. Never on the wire. Concatenated by [`RepoConfig::absorb`],
    /// duplicates dropped.
    #[serde(skip)]
    pub construction_sites: Vec<ConfigFact>,
    /// Test files the helper declined to read. Not a construction
    /// fact: a retrieval statistic that rides the repo-scoped record because
    /// that record is the one line every helper writes. Additive within v2
    /// (defaults to zero on a stream from a helper that predates it), and
    /// carried by whichever record kind the helper emits -- tsindex's
    /// `repo_config`, pyindex's `retrieval_stats` -- so [`parse_stream`]
    /// reads it off both. SUMMED by [`RepoConfig::absorb`]: each helper
    /// reports the files it skipped in one invocation, and a polyglot or
    /// batched stream carries several.
    #[serde(default)]
    pub test_files_skipped: usize,
    /// The repo-relative paths behind that count. The count alone cannot be
    /// attributed to files, and the packet index needs to flag each skipped
    /// file so a warm scan reports the repository-wide number from reused
    /// entries instead of the delta it happened to re-parse. Concatenated
    /// by [`RepoConfig::absorb`] alongside the count.
    #[serde(default)]
    pub test_files_skipped_paths: Vec<String>,
    /// The repo-relative files whose parse raised errors, so the packets
    /// retrieved from them are a floor and not the whole answer.
    /// cindex reports the units it parsed only partly, as
    /// `tus_incomplete_paths` on its `retrieval_stats` record; pyindex and
    /// javaindex report the files they could not read at all, as
    /// `files_failed_paths` on theirs. [`parse_stream`] collects both here;
    /// the language of the path says which it is.
    /// The packet index flags each file, for the same reason it flags a
    /// skipped test file: a warm scan reuses the entry and has to say so.
    /// Concatenated by [`RepoConfig::absorb`]: a batch names the units it
    /// parsed. Left off the wire when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parse_incomplete_paths: Vec<String>,
    /// Workspaces that declare dependencies but have no installed tree, as
    /// the helper saw them. Like `test_files_skipped`, a
    /// retrieval statistic on the repo-scoped record, additive within v2 and
    /// zero from a helper that does not report it. Only tsindex does: an
    /// uninstalled tree is resolved from import syntax, at tier `medium`,
    /// with no `client_version`. SUMMED by [`RepoConfig::absorb`], which is
    /// right across languages and WRONG across the batches of one helper,
    /// since each batch restates the whole-repo number; read it through
    /// [`RepoConfig::uninstalled_dependency_trees`].
    #[serde(default)]
    pub dependency_trees_uninstalled: usize,
    /// The repo-relative workspace directories behind that count.
    /// Concatenated by [`RepoConfig::absorb`], repeats included.
    #[serde(default)]
    pub dependency_trees_uninstalled_paths: Vec<String>,
    /// The include graph, one edge list per parsed translation unit.
    /// Only cindex reports it, as `tu_includes` records
    /// that [`parse_stream`] collects here. The packet index stores each
    /// list beside the TU's packets, so a changed header invalidates the
    /// TUs that include it. Concatenated by [`RepoConfig::absorb`]. Left off
    /// the wire when empty, so the `repo_config` the other helpers write is
    /// unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tu_includes: Vec<TuIncludes>,
    /// The retrieval denominator per language. Additive within
    /// v2: a helper that predates it, or does not measure it, leaves it empty
    /// and COVERAGE says nothing rather than inventing a number.
    /// Not serialized when empty, so a helper that does not measure it
    /// (rustindex) emits the same record it always did.
    #[serde(
        default,
        deserialize_with = "null_as_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub retrieval: Vec<RetrievalCensus>,
}

/// The in-repo files one translation unit includes, transitively. Paths are
/// repo-relative and forward-slashed, like a site's `file_path`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TuIncludes {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub includes: Vec<String>,
}

/// How many call sites one language's extractor RETRIEVED out of the ones
/// that exist.
///
/// Resolution coverage is measured over retrieved sites only, and the
/// extractor tables decide what is retrieved -- so "94% resolved" can be a
/// statement about the tables rather than the repo. This is the other
/// denominator. `calls_resolved` is crude by design (every call whose callee
/// the type checker resolved, most of them not I/O); `unretrieved` is the
/// sharp half: calls the helper's corpus knows are I/O and its tables do not
/// retrieve, keyed by surface (`io.ReadAll`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RetrievalCensus {
    #[serde(default)]
    pub lang: String,
    #[serde(default)]
    pub calls_resolved: usize,
    #[serde(default)]
    pub candidates: usize,
    #[serde(default, deserialize_with = "null_as_default")]
    pub unretrieved: std::collections::BTreeMap<String, usize>,
    /// Protective sites retrieved (a rate limiter's decision), test files
    /// included. Not candidates: no spec judges them. Zero from a helper
    /// that retrieves none.
    #[serde(default)]
    pub protective_sites: usize,
}

impl RepoConfig {
    /// Fold a second repo-scoped record into this one.
    ///
    /// The concatenated multi-language stream carries one `repo_config` per
    /// helper RUN: each of goindex/tsindex/javaindex emits one, and a batched
    /// `--files` invocation emits one PER BATCH. Until an earlier change's
    /// follow-up, [`parse_stream`] let the LAST one win unconditionally, so a
    /// later language's EMPTY `repo_config` erased an earlier language's
    /// construction facts — on a Go+Java repo, javaindex's "emitted even when
    /// empty" record silently dropped every `http.Server{WriteTimeout: ...}`
    /// fact goindex had just put on the wire. Only a non-empty check in one
    /// caller (`retrieve_full`) papered over one instance of that hazard.
    ///
    /// Merging is the faithful semantics: construction facts are keyed by
    /// type name downstream, and type names are language-qualified
    /// (`net/http.Server` vs `java.net.http.HttpClient`), so facts from two
    /// languages never collide — they accumulate. Duplicates are dropped by
    /// full equality because a batched helper emits its whole-repo
    /// constructions once per batch; under last-wins that self-deduplicated,
    /// under merge it must be explicit.
    ///
    /// The first non-empty `snapshot_id` wins: every helper in one scan is
    /// invoked with the same `--name`, so later values are either identical
    /// or the empty string of a zero-valued record.
    pub fn absorb(&mut self, other: RepoConfig) {
        if self.snapshot_id.is_empty() {
            self.snapshot_id = other.snapshot_id;
        }
        for fact in other.constructions {
            if !self.constructions.contains(&fact) {
                self.constructions.push(fact);
            }
        }
        for fact in other.construction_sites {
            if !self.construction_sites.contains(&fact) {
                self.construction_sites.push(fact);
            }
        }
        self.test_files_skipped += other.test_files_skipped;
        self.test_files_skipped_paths
            .extend(other.test_files_skipped_paths);
        self.parse_incomplete_paths
            .extend(other.parse_incomplete_paths);
        // REPLACED per language, never summed: each helper run reports the
        // whole repo, and a batched stream repeats it once per batch.
        for census in other.retrieval {
            match self.retrieval.iter_mut().find(|r| r.lang == census.lang) {
                Some(slot) => *slot = census,
                None => self.retrieval.push(census),
            }
        }
        self.dependency_trees_uninstalled += other.dependency_trees_uninstalled;
        self.dependency_trees_uninstalled_paths
            .extend(other.dependency_trees_uninstalled_paths);
        self.tu_includes.extend(other.tu_includes);
    }

    /// Fold tsindex's and javaindex's per-construction facts into one fact
    /// per type.
    ///
    /// Both write one fact per construction, with its file and line.
    /// Bounds are judged per type, so the facts of one type become one, with
    /// no file or line: the fields unioned in the order they first appear
    /// (sorted for a Java type, the order javaindex wrote them in when it
    /// wrote one fact per type), the `timeout_via` functions unioned and
    /// sorted by symbol, file and line. The folded fact takes the place of
    /// the type's first one; the facts as written move to
    /// `construction_sites`. A fact is folded when its file is a TypeScript,
    /// JavaScript or Java source, so another helper's facts, and a fact that
    /// names no file, stay as they are. Running it again changes nothing.
    pub fn fold_constructions(&mut self) {
        let mut folded: Vec<ConfigFact> = Vec::new();
        let mut slot_of: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut java_slots: Vec<usize> = Vec::new();
        for fact in std::mem::take(&mut self.constructions) {
            if !is_typescript_source(&fact.file) && !fact.file.ends_with(".java") {
                folded.push(fact);
                continue;
            }
            let slot = *slot_of.entry(fact.type_name.clone()).or_insert_with(|| {
                folded.push(ConfigFact {
                    type_name: fact.type_name.clone(),
                    ..ConfigFact::default()
                });
                folded.len() - 1
            });
            if fact.file.ends_with(".java") && !java_slots.contains(&slot) {
                java_slots.push(slot);
            }
            let into = &mut folded[slot];
            for f in &fact.fields {
                if !into.fields.contains(f) {
                    into.fields.push(f.clone());
                }
            }
            for f in &fact.zero_fields {
                if !into.zero_fields.contains(f) {
                    into.zero_fields.push(f.clone());
                }
            }
            for v in &fact.timeout_via {
                if !into.timeout_via.iter().any(|w| same_function(w, v)) {
                    into.timeout_via.push(v.clone());
                }
            }
            if !self.construction_sites.contains(&fact) {
                self.construction_sites.push(fact);
            }
        }
        for &slot in slot_of.values() {
            folded[slot]
                .timeout_via
                .sort_by_cached_key(|v| format!("{} {}:{}", v.symbol, v.file, v.line));
        }
        for slot in java_slots {
            folded[slot].fields.sort();
            folded[slot].zero_fields.sort();
        }
        self.constructions = folded;
    }

    /// How many dependency trees ONE helper's stream reported uninstalled.
    ///
    /// The distinct named workspaces when the helper named them, because a
    /// batched `--files` run writes one repo-scoped record per batch and
    /// every one restates the same whole-repo state: three batches over a
    /// repo with two uninstalled workspaces sum to six. The summed count is
    /// the fallback for a record that carries the number without the names.
    pub fn uninstalled_dependency_trees(&self) -> usize {
        if self.dependency_trees_uninstalled_paths.is_empty() {
            return self.dependency_trees_uninstalled;
        }
        self.dependency_trees_uninstalled_paths
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    }
}

/// Whether a repo-relative path is a source tsindex reads.
fn is_typescript_source(file: &str) -> bool {
    [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| file.ends_with(ext))
}

/// Whether two `timeout_via` entries locate the same function.
fn same_function(a: &Snippet, b: &Snippet) -> bool {
    a.symbol == b.symbol && a.file == b.file && a.line == b.line
}

/// Parse a retriever's JSONL stream into sites plus the repo-scoped record.
/// Unparseable lines are skipped rather than fatal: a retriever bug should
/// degrade coverage, not abort a scan, and coverage is reported separately.
///
/// Version negotiation: a record stamped with a `packet_schema` newer than
/// [`PACKET_SCHEMA`] is REFUSED (counted as skipped), never parsed on the
/// guess that the shape still fits. Older stamps (and unstamped v1-era lines)
/// are accepted: v2 is a strict superset, so their fields default cleanly.
pub fn parse_stream(text: &str) -> (Vec<Site>, RepoConfig, usize) {
    let mut sites = Vec::new();
    let mut cfg = RepoConfig::default();
    let mut skipped = 0usize;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if let Some(version) = v.get("packet_schema").and_then(|s| s.as_u64()) {
            if version > u64::from(PACKET_SCHEMA) {
                skipped += 1;
                continue;
            }
        }
        if let Some(kind) = v.get("kind").and_then(|k| k.as_str()) {
            // Repo-scoped records ride the same stream, tagged by `kind`.
            // Only repo_config is consumed here; any other kind (e.g. the G7
            // repo_structure record) belongs to its own consumer and must not
            // fall through into Site parsing, where every-field-defaulted
            // serde would mint a junk site out of it.
            if kind == "repo_config" {
                if let Ok(rc) = serde_json::from_value::<RepoConfig>(v) {
                    // MERGED, never replaced (see [`RepoConfig::absorb`]): on
                    // a polyglot stream a later language's empty repo_config
                    // must not erase an earlier language's construction facts.
                    cfg.absorb(rc);
                }
            } else if kind == "retrieval_stats" {
                // A helper with no construction facts to report (pyindex)
                // carries the count on its own repo-scoped record instead.
                // Only this documented carrier is read: a future record of
                // another kind with a same-named field must not be summed
                // into the count without anyone deciding it should be.
                if let Some(n) = v.get("test_files_skipped").and_then(|n| n.as_u64()) {
                    cfg.test_files_skipped += usize::try_from(n).unwrap_or(usize::MAX);
                }
                if let Some(paths) = v.get("test_files_skipped_paths").and_then(|p| p.as_array()) {
                    cfg.test_files_skipped_paths
                        .extend(paths.iter().filter_map(|p| p.as_str().map(String::from)));
                }
                // cindex names the units that parsed with errors on the same
                // record, and pyindex and javaindex the files they could not
                // read.
                for field in ["tus_incomplete_paths", "files_failed_paths"] {
                    if let Some(paths) = v.get(field).and_then(|p| p.as_array()) {
                        cfg.parse_incomplete_paths
                            .extend(paths.iter().filter_map(|p| p.as_str().map(String::from)));
                    }
                }
            } else if kind == "tu_includes" {
                if let Ok(edges) = serde_json::from_value::<TuIncludes>(v) {
                    cfg.tu_includes.push(edges);
                }
            }
            continue;
        }
        match serde_json::from_value::<Site>(v) {
            Ok(s) => sites.push(s),
            Err(_) => skipped += 1,
        }
    }
    // Once, after every record is in: a batched run writes one repo_config
    // per batch, and the facts of one type are folded across all of them.
    cfg.fold_constructions();
    (sites, cfg, skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_production_material_is_not_runtime_scoped() {
        // All of it routes to TestSupport so the content lane's
        // test_support->medium demotion reaches it too, and blocking stays
        // reserved for production paths.
        for p in [
            "ingestion/examples/sample_configs/drives/sample_drive_data.yaml",
            "pkg/samples/config.yaml",
            "app/sample_drive_data.yaml",
            "docs/impersonation-design.md",
            "internal/fixtures/keys.pem",
            "src/testdata/creds.json",
            // Mid-token "test" packages the /test and test_ guards miss.
            "ingestion/src/_openmetadata_testutils/kafka/load_csv_data.py",
            "pkg/testsupport/fake.go",
            "src/testing/harness.py",
        ] {
            assert_eq!(
                scope_of(p),
                ScopeClass::TestSupport,
                "{p} must be non-production"
            );
        }
        // Production paths stay runtime — blocking must still reach a real leak.
        // "latest" contains "test" but not "/test"/"test_"/"testutils", so the
        // widening must NOT catch it. (A pre-existing narrower imprecision, out
        // of scope here: "greatest_handler" contains "test_" and so demotes —
        // noted, not fixed in this change.)
        assert_eq!(scope_of("internal/api/handler.go"), ScopeClass::Runtime);
        assert_eq!(scope_of("src/server/auth.py"), ScopeClass::Runtime);
        assert_eq!(
            scope_of("src/latestrelease/handler.go"),
            ScopeClass::Runtime
        );
    }

    #[test]
    fn specified_dev_tool_entry_points_are_dev_only() {
        // an earlier change. `setup.py` and `noxfile.py` are names a TOOL defines:
        // the packaging frontend runs one, the nox runner reads the other, and
        // neither is imported by product code. An unbounded call in them
        // blocks a build, not a request.
        assert_eq!(scope_of("setup.py"), ScopeClass::DevOnly);
        assert_eq!(scope_of("svc/setup.py"), ScopeClass::DevOnly);
        assert_eq!(scope_of("noxfile.py"), ScopeClass::DevOnly);
        // A packaging FIXTURE keeps its test-support class: the test guards
        // run first, so this is material for a test, not tooling for a build.
        assert_eq!(scope_of("tests/fixtures/setup.py"), ScopeClass::TestSupport);
    }

    #[test]
    fn build_tool_names_alone_never_exempt_a_file() {
        // THE CONSERVATIVE HALF. A false dev_only hides a real finding, so a
        // name is only enough when a tool's SPECIFICATION fixes its meaning.
        // These do not qualify, and the repo-evidence lane (rvl::devscope)
        // is what exempts the first one — and only when pyproject declares it.
        assert_eq!(scope_of("hatch_build.py"), ScopeClass::Runtime);
        // Celery's/RQ's conventional worker module has the same name as
        // invoke's task file. Demoting it would exempt production workers.
        assert_eq!(scope_of("tasks.py"), ScopeClass::Runtime);
        assert_eq!(scope_of("app/tasks.py"), ScopeClass::Runtime);
        assert_eq!(scope_of("manage.py"), ScopeClass::Runtime);
        // Not a suffix match: a product module whose name merely ends in one
        // of the tooling names stays runtime.
        assert_eq!(scope_of("app/prod_setup.py"), ScopeClass::Runtime);
    }

    #[test]
    fn repo_evidence_overrides_the_path_class() {
        // the scan pipeline stamps what the repo DECLARES, and
        // every consumer reads it through `Site::scope`.
        let mut s = Site {
            file_path: "hatch_build.py".into(),
            ..Default::default()
        };
        assert_eq!(s.scope(), ScopeClass::Runtime, "no evidence: path decides");
        s.scope_override = Some(ScopeClass::DevOnly);
        assert_eq!(s.scope(), ScopeClass::DevOnly);
    }

    #[test]
    fn a_scope_override_round_trips_and_is_absent_when_unset() {
        // Sites cross the packet stream and the incremental index as JSON.
        let s = Site {
            file_path: "hatch_build.py".into(),
            scope_override: Some(ScopeClass::DevOnly),
            ..Default::default()
        };
        let text = serde_json::to_string(&s).unwrap();
        assert!(text.contains("\"scope_override\":\"dev_only\""), "{text}");
        let back: Site = serde_json::from_str(&text).unwrap();
        assert_eq!(back.scope(), ScopeClass::DevOnly);
        // Unset stays off the wire: retrievers emit no such field, and their
        // records must keep matching the shape byte for byte.
        let plain = Site {
            file_path: "a.py".into(),
            ..Default::default()
        };
        assert!(!serde_json::to_string(&plain)
            .unwrap()
            .contains("scope_override"));
    }

    #[test]
    fn not_applicable_is_not_a_decided_label() {
        assert!(Verdict::Violates.is_decided());
        assert!(Verdict::Satisfies.is_decided());
        assert!(!Verdict::Abstain.is_decided());
        assert!(
            !Verdict::NotApplicable.is_decided(),
            "a rejected candidate is not a label"
        );
    }

    #[test]
    fn resolved_includes_not_applicable_but_not_abstain() {
        // "Resolved" is the human coverage notion: the scanner reached a
        // conclusion, including "this call does not block". Only Abstain is
        // unresolved.
        assert!(Verdict::Violates.is_resolved());
        assert!(Verdict::Satisfies.is_resolved());
        assert!(
            Verdict::NotApplicable.is_resolved(),
            "a non-blocking call is resolved, not an abstention"
        );
        assert!(!Verdict::Abstain.is_resolved());
    }

    #[test]
    fn provenance_complete_requires_neither_cap_hit() {
        let mut p = Provenance::default();
        assert!(p.complete());
        p.hit_caller_budget = true;
        assert!(
            !p.complete(),
            "a truncated search must not license reasoning from absence"
        );
    }

    #[test]
    fn a_wrapper_in_provenance_survives_the_round_trip_and_is_absent_when_none() {
        let p: Provenance =
            serde_json::from_str(r#"{"wrapper":"example.com/app/vault.Conns.Exec"}"#).unwrap();
        assert_eq!(
            p.wrapper.as_deref(),
            Some("example.com/app/vault.Conns.Exec")
        );
        let back = serde_json::to_string(&p).unwrap();
        assert!(back.contains(r#""wrapper":"example.com/app/vault.Conns.Exec""#));
        let none = serde_json::to_string(&Provenance::default()).unwrap();
        assert!(!none.contains("wrapper"), "{none}");
    }

    #[test]
    fn repo_config_record_does_not_become_a_site() {
        let stream = concat!(
            r#"{"file_path":"a.go","line_number":7,"func":"Query","client_type":"db.Pool"}"#,
            "\n",
            r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"net/http.Server","fields":["WriteTimeout"]}]}"#,
            "\n"
        );
        let (sites, cfg, skipped) = parse_stream(stream);
        assert_eq!(sites.len(), 1);
        assert_eq!(skipped, 0);
        assert_eq!(cfg.constructions.len(), 1);
        assert_eq!(sites[0].id(), "a.go:7");
    }

    /// tsindex writes one construction fact per construction, with its file
    /// and line. Folded, the facts of one type are the one per-type fact the
    /// bounds are judged on, equal to the record that names the same
    /// constructions per type; the facts as written stay beside it, and
    /// another helper's facts are left alone. A batched run repeats the
    /// record, and the repeat changes nothing.
    #[test]
    fn typescript_construction_facts_fold_into_the_per_type_form() {
        let per_construction = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"ospreykit.Client","fields":["timeout"],"timeout_via":[{"file":"src/wire/slow.ts","line":4,"symbol":"fetch"}],"file":"src/feeds.ts","line":12},{"type":"ospreykit.Client","fields":["requestTimeout","timeout"],"file":"src/perches.mjs","line":3},{"type":"ospreykit.Client","fields":[],"timeout_via":[{"file":"src/wire/fast.ts","line":9,"symbol":"fetch"},{"file":"src/wire/slow.ts","line":4,"symbol":"fetch"}],"file":"src/roosts.tsx","line":30},{"type":"tallow.Pool","fields":["connectTimeout"],"file":"src/db.ts","line":7}]}"#;
        let per_type = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"ospreykit.Client","fields":["timeout","requestTimeout"],"timeout_via":[{"file":"src/wire/fast.ts","line":9,"symbol":"fetch"},{"file":"src/wire/slow.ts","line":4,"symbol":"fetch"}]},{"type":"tallow.Pool","fields":["connectTimeout"]}]}"#;
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"net/http.Server","fields":["WriteTimeout"],"file":"cmd/api/main.go","line":21}]}"#;

        let (_, folded, skipped) =
            parse_stream(&format!("{go}\n{per_construction}\n{per_construction}\n"));
        let (_, want, _) = parse_stream(&format!("{go}\n{per_type}\n"));
        assert_eq!(skipped, 0);
        assert_eq!(folded.constructions, want.constructions);
        assert_eq!(folded.constructions[0].file, "cmd/api/main.go");
        assert!(want.construction_sites.is_empty());

        let sites: Vec<(&str, u32)> = folded
            .construction_sites
            .iter()
            .map(|c| (c.file.as_str(), c.line))
            .collect();
        assert_eq!(
            sites,
            [
                ("src/feeds.ts", 12),
                ("src/perches.mjs", 3),
                ("src/roosts.tsx", 30),
                ("src/db.ts", 7),
            ]
        );

        // Folding again, or absorbing the folded record, changes nothing.
        let mut again = folded.clone();
        again.fold_constructions();
        assert_eq!(again.constructions, folded.constructions);
        assert_eq!(again.construction_sites, folded.construction_sites);
        let mut merged = RepoConfig::default();
        merged.absorb(folded.clone());
        merged.absorb(folded.clone());
        assert_eq!(merged.constructions, folded.constructions);
        assert_eq!(merged.construction_sites, folded.construction_sites);
    }

    /// javaindex writes one construction fact per construction too. Two
    /// constructions of one type in two files are two facts, each with its
    /// own file and line; folded, they are the per-type fact, fields sorted
    /// as javaindex wrote them per type.
    #[test]
    fn java_construction_facts_fold_into_the_per_type_form() {
        let per_construction = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"dev.pebblerun.wire.Courier","fields":["connectTimeout"],"file":"core/src/dev/pebblerun/Dock.java","line":14},{"type":"dev.pebblerun.wire.Courier","fields":["callTimeout","connectTimeout"],"file":"edge/src/dev/pebblerun/Gate.java","line":6},{"type":"java.net.http.HttpClient","fields":["connectTimeout"],"file":"edge/src/dev/pebblerun/Gate.java","line":22}]}"#;
        let per_type = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"dev.pebblerun.wire.Courier","fields":["callTimeout","connectTimeout"]},{"type":"java.net.http.HttpClient","fields":["connectTimeout"]}]}"#;

        let (_, folded, skipped) =
            parse_stream(&format!("{per_construction}\n{per_construction}\n"));
        let (_, want, _) = parse_stream(&format!("{per_type}\n"));
        assert_eq!(skipped, 0);
        assert_eq!(folded.constructions, want.constructions);
        let sites: Vec<(&str, &str, u32)> = folded
            .construction_sites
            .iter()
            .map(|c| (c.type_name.as_str(), c.file.as_str(), c.line))
            .collect();
        assert_eq!(
            sites,
            [
                (
                    "dev.pebblerun.wire.Courier",
                    "core/src/dev/pebblerun/Dock.java",
                    14
                ),
                (
                    "dev.pebblerun.wire.Courier",
                    "edge/src/dev/pebblerun/Gate.java",
                    6
                ),
                (
                    "java.net.http.HttpClient",
                    "edge/src/dev/pebblerun/Gate.java",
                    22
                ),
            ]
        );
    }

    /// THE POLYGLOT ERASURE HAZARD (follow-up). The concatenated
    /// multi-language stream carries one `repo_config` per helper run —
    /// goindex, tsindex and javaindex each emit one, javaindex "even when
    /// empty" — and last-wins meant whichever language ran LAST decided
    /// whether every other language's construction facts survived. A Go
    /// `http.Server{WriteTimeout}` fact erased by Java's empty record is a
    /// timeout the propagation layer can no longer see: a silent false
    /// negative. Facts must survive in BOTH orders.
    #[test]
    fn a_second_empty_repo_config_does_not_erase_construction_facts() {
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"net/http.Server","fields":["WriteTimeout"]}]}"#;
        let java_empty = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[]}"#;
        for (name, stream) in [
            ("facts first", format!("{go}\n{java_empty}\n")),
            ("empty first", format!("{java_empty}\n{go}\n")),
        ] {
            let (_, cfg, skipped) = parse_stream(&stream);
            assert_eq!(skipped, 0, "{name}");
            assert_eq!(
                cfg.constructions.len(),
                1,
                "{name}: the non-empty language's facts must survive"
            );
            assert_eq!(cfg.constructions[0].type_name, "net/http.Server", "{name}");
            assert_eq!(cfg.snapshot_id, "x", "{name}");
        }
    }

    /// Two languages that BOTH carry facts accumulate — merging is the point,
    /// not a tiebreak. And a repeated record (a batched helper emits its
    /// whole-repo constructions once per `--files` batch) must not duplicate:
    /// last-wins deduplicated that by accident, the merge does it on purpose.
    #[test]
    fn repo_configs_from_two_languages_merge_and_batches_do_not_duplicate() {
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"net/http.Server","fields":["WriteTimeout"]}]}"#;
        let ts = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"axios.AxiosInstance","fields":["timeout"]}]}"#;
        let stream = format!("{go}\n{ts}\n{go}\n");
        let (_, cfg, skipped) = parse_stream(&stream);
        assert_eq!(skipped, 0);
        let types: Vec<&str> = cfg
            .constructions
            .iter()
            .map(|c| c.type_name.as_str())
            .collect();
        assert_eq!(
            types,
            vec!["net/http.Server", "axios.AxiosInstance"],
            "both languages' facts must be present, each exactly once"
        );
    }

    /// The degenerate record the original bug emitted
    /// (`{"kind":"","snapshot_id":"","constructions":null}`) has an empty
    /// kind, so it never reaches the repo_config arm at all — but a
    /// zero-valued record that DOES say repo_config must also change nothing.
    #[test]
    fn a_zero_valued_repo_config_changes_nothing() {
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"net/http.Server","fields":["WriteTimeout"]}]}"#;
        let zero = r#"{"kind":"repo_config","snapshot_id":"","constructions":null}"#;
        let (_, cfg, _) = parse_stream(&format!("{go}\n{zero}\n"));
        assert_eq!(cfg.constructions.len(), 1);
        assert_eq!(cfg.snapshot_id, "x");
    }

    /// goindex's retrieval census rides its `repo_config`.
    /// Every run reports the WHOLE repo (goindex loads every module whatever
    /// `--files` says), so a batched stream carrying the same language twice
    /// must REPLACE, not sum -- summing would double the denominator -- while
    /// a second language accumulates beside it.
    #[test]
    fn retrieval_census_rides_repo_config_and_replaces_per_language() {
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[],"retrieval":[{"lang":"go","calls_resolved":900,"candidates":40,"unretrieved":{"io.ReadAll":3}}]}"#;
        let other = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[],"retrieval":[{"lang":"typescript","calls_resolved":10,"candidates":2,"unretrieved":{}}]}"#;
        let old = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[]}"#;
        let (sites, cfg, skipped) = parse_stream(&format!(
            "{go}
{other}
{go}
{old}
"
        ));
        assert!(sites.is_empty());
        assert_eq!(skipped, 0);
        assert_eq!(cfg.retrieval.len(), 2, "{:?}", cfg.retrieval);
        let g = cfg.retrieval.iter().find(|r| r.lang == "go").unwrap();
        assert_eq!(
            (g.calls_resolved, g.candidates),
            (900, 40),
            "batches must not sum"
        );
        assert_eq!(g.unretrieved.get("io.ReadAll"), Some(&3));
    }

    /// The test-file skip count rides whichever repo-scoped
    /// record a helper writes: tsindex's `repo_config`, pyindex's
    /// `retrieval_stats`. Both are consumed, and a polyglot stream SUMS
    /// them, because a count that only one record kind could carry would be
    /// a count only one language could report.
    #[test]
    fn test_files_skipped_rides_the_repo_scoped_record_of_either_kind() {
        let ts = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"test_files_skipped":3}"#;
        let py = r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"x","lang":"python","files_total":1,"files_parsed":1,"files_failed":0,"sites":0,"test_files_skipped":2}"#;
        let (sites, cfg, skipped) = parse_stream(&format!("{ts}\n{py}\n"));
        assert!(sites.is_empty(), "a stats record is never a site");
        assert_eq!(skipped, 0);
        assert_eq!(cfg.test_files_skipped, 5);
    }

    /// The skipped files are NAMED beside the count, and the names are
    /// merged across records like the count is: the packet index flags each
    /// one so a warm scan can report the repository-wide number.
    #[test]
    fn skipped_test_paths_are_carried_and_merged_across_records() {
        let ts = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"test_files_skipped":1,"test_files_skipped_paths":["e2e/login.ts"]}"#;
        let py = r#"{"packet_schema":2,"kind":"retrieval_stats","snapshot_id":"x","lang":"python","files_total":1,"files_parsed":1,"files_failed":0,"sites":0,"test_files_skipped":2,"test_files_skipped_paths":["tests/test_a.py","conftest.py"]}"#;
        let (_, cfg, _) = parse_stream(&format!("{ts}\n{py}\n"));
        assert_eq!(cfg.test_files_skipped, 3);
        assert_eq!(
            cfg.test_files_skipped_paths,
            vec!["e2e/login.ts", "tests/test_a.py", "conftest.py"]
        );
    }

    /// cindex names the translation units that parsed with errors.
    /// The paths are carried, and merged across the records
    /// of a batched run, so the packet index can flag each file.
    #[test]
    fn incomplete_parse_paths_are_carried_and_merged_across_records() {
        let a = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"c_cpp","tus_total":2,"tus_parsed":2,"tus_failed":0,"tus_incomplete":1,"tus_incomplete_paths":["src/a.c"],"includes_missing":1,"decls_unresolved":3}"#;
        let b = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"c_cpp","tus_total":1,"tus_parsed":1,"tus_failed":0,"tus_incomplete":1,"tus_incomplete_paths":["src/b.c"],"includes_missing":0,"decls_unresolved":1}"#;
        let clean = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"c_cpp","tus_total":1,"tus_parsed":1,"tus_failed":0,"tus_incomplete":0,"tus_incomplete_paths":[]}"#;
        let (_, cfg, _) = parse_stream(&format!("{a}\n{b}\n{clean}\n"));
        assert_eq!(cfg.parse_incomplete_paths, vec!["src/a.c", "src/b.c"]);

        // Only the documented carrier is read, like the test-file skip.
        let other = r#"{"packet_schema":2,"kind":"repo_structure","snapshot_id":"x","tus_incomplete_paths":["x.c"]}"#;
        assert!(parse_stream(other).1.parse_incomplete_paths.is_empty());
    }

    /// pyindex and javaindex name the files they could not read on their own
    /// `retrieval_stats` record, and the paths join the same list.
    #[test]
    fn files_a_helper_could_not_read_join_the_incomplete_paths() {
        let py = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"python","files_total":2,"files_parsed":1,"files_failed":1,"files_failed_paths":["svc/broken.py"],"sites":0}"#;
        let java = r#"{"kind":"retrieval_stats","packet_schema":2,"snapshot_id":"x","lang":"java","files_failed":1,"files_failed_paths":["src/Deep.java"]}"#;
        let (_, cfg, _) = parse_stream(&format!("{py}\n{java}\n"));
        assert_eq!(
            cfg.parse_incomplete_paths,
            vec!["svc/broken.py", "src/Deep.java"]
        );
    }

    /// cindex writes one `tu_includes` record per parsed TU.
    /// They are carried on the repo-scoped record, concatenated across
    /// helper runs, and never fall through into Site parsing.
    #[test]
    fn tu_includes_records_are_carried_and_merged_across_records() {
        let a = r#"{"packet_schema":2,"kind":"tu_includes","snapshot_id":"x","lang":"c_cpp","file":"src/a.c","includes":["include/api.h"]}"#;
        let b = r#"{"packet_schema":2,"kind":"tu_includes","snapshot_id":"x","lang":"c_cpp","file":"src/b.c","includes":[]}"#;
        let (sites, cfg, skipped) = parse_stream(&format!("{a}\n{b}\n"));
        assert!(sites.is_empty());
        assert_eq!(skipped, 0);
        assert_eq!(
            cfg.tu_includes,
            vec![
                TuIncludes {
                    file: "src/a.c".to_string(),
                    includes: vec!["include/api.h".to_string()],
                },
                TuIncludes {
                    file: "src/b.c".to_string(),
                    includes: Vec::new(),
                },
            ]
        );
        let mut merged = RepoConfig::default();
        merged.absorb(cfg.clone());
        merged.absorb(cfg);
        assert_eq!(merged.tu_includes.len(), 4);
    }

    /// tsindex reports the workspaces it resolved from import syntax on its
    /// `repo_config` record, count and paths. Both are read,
    /// and both merge across records the way the test-file skip does.
    #[test]
    fn uninstalled_dependency_trees_are_carried_and_merged_across_records() {
        let a = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"dependency_trees_uninstalled":2,"dependency_trees_uninstalled_paths":["backend","frontend"]}"#;
        let b = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"dependency_trees_uninstalled":1,"dependency_trees_uninstalled_paths":["tools"]}"#;
        let (_, cfg, skipped) = parse_stream(&format!("{a}\n{b}\n"));
        assert_eq!(skipped, 0);
        assert_eq!(cfg.dependency_trees_uninstalled, 3);
        assert_eq!(
            cfg.dependency_trees_uninstalled_paths,
            vec!["backend", "frontend", "tools"]
        );
        assert_eq!(cfg.uninstalled_dependency_trees(), 3);
    }

    /// A batched `--files` run writes one `repo_config` per batch, and each
    /// restates the WHOLE-REPO dependency state. The reported number is the
    /// distinct workspaces, not the sum: two uninstalled workspaces seen by
    /// three batches are two, not six.
    #[test]
    fn batches_restating_the_same_uninstalled_trees_count_them_once() {
        let rec = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"dependency_trees_uninstalled":2,"dependency_trees_uninstalled_paths":["backend","frontend"]}"#;
        let (_, cfg, _) = parse_stream(&format!("{rec}\n{rec}\n{rec}\n"));
        assert_eq!(cfg.uninstalled_dependency_trees(), 2);
    }

    /// A record that carries the count without the names still reports it,
    /// and a helper that reports neither (goindex, pyindex) reads as zero.
    #[test]
    fn an_unnamed_uninstalled_count_is_kept_and_an_absent_one_is_zero() {
        let unnamed = r#"{"packet_schema":2,"kind":"repo_config","snapshot_id":"x","constructions":[],"dependency_trees_uninstalled":1}"#;
        let (_, cfg, _) = parse_stream(&format!("{unnamed}\n"));
        assert_eq!(cfg.uninstalled_dependency_trees(), 1);
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[]}"#;
        let (_, cfg, _) = parse_stream(&format!("{go}\n"));
        assert_eq!(cfg.uninstalled_dependency_trees(), 0);
        assert!(cfg.dependency_trees_uninstalled_paths.is_empty());
    }

    /// Only the two documented carriers are read. A future repo-scoped
    /// record of another kind that happens to carry a same-named field must
    /// not be summed into the count without anyone deciding it should be.
    #[test]
    fn the_count_is_read_off_the_documented_record_kinds_only() {
        let other = r#"{"packet_schema":2,"kind":"repo_structure","snapshot_id":"x","test_files_skipped":7,"test_files_skipped_paths":["x.py"]}"#;
        let (sites, cfg, skipped) = parse_stream(&format!("{other}\n"));
        assert!(sites.is_empty());
        assert_eq!(skipped, 0, "an unknown kind is routed away, not dropped");
        assert_eq!(cfg.test_files_skipped, 0);
        assert!(cfg.test_files_skipped_paths.is_empty());
    }

    /// A helper that predates the field (goindex, an older pyindex) stamps
    /// no count, and the absence must read as zero, not as a parse failure
    /// that drops the construction facts riding the same record.
    #[test]
    fn a_record_without_the_count_is_zero_skipped() {
        let go = r#"{"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"net/http.Server","fields":["WriteTimeout"]}]}"#;
        let (_, cfg, skipped) = parse_stream(&format!("{go}\n"));
        assert_eq!(skipped, 0);
        assert_eq!(cfg.test_files_skipped, 0);
        assert_eq!(cfg.constructions.len(), 1);
    }

    /// Every text field that can carry source is redacted as a site is read,
    /// whatever reads it: a helper stream, a `--retrieved` file, the index.
    #[test]
    fn a_site_never_holds_a_literal_credential() {
        let line = serde_json::json!({
            "file_path": "db.go", "line_number": 3, "func": "Open",
            "client_type": "database/sql",
            "snippet": r#"sql.Open("postgres", "postgres://u:hunter2@db/app")"#,
            "enclosing_function_body": r#"pw := "x"; db := connect(password="hunter2")"#,
            "callers": [{"file": "a.py", "line": 1, "source": "Pool(password='hunter2')"}],
            "client_construction": [{"source": r#"new SqlConnection("Server=h;Password=hunter2;")"#}],
            "callees": null,
            "const_args": [
                {"index": 1, "value": r#""postgres://u:hunter2@db/app""#, "how": "literal"},
                {"index": 2, "name": "password", "value": "'hunter2'", "how": "literal"}
            ]
        })
        .to_string();
        let (sites, _, skipped) = parse_stream(&line);
        assert_eq!((sites.len(), skipped), (1, 0));
        let s = &sites[0];
        let out = serde_json::to_string(s).unwrap();
        assert!(!out.contains("hunter2"), "{out}");
        assert_eq!(s.const_args[0].value, r#""postgres://u:<redacted>@db/app""#);
        assert_eq!(s.const_args[1].value, "'<redacted>'");
        assert!(s.snippet.contains("postgres://u:<redacted>@db/app"));
    }

    #[test]
    fn schema_v2_fields_round_trip() {
        // A v2 record survives serialize -> parse with its constant-argument
        // evidence and macro flag intact. The contract is the boundary; losing
        // a field in transit is how evidence silently disappears.
        let s = Site {
            file_path: "a.c".into(),
            line_number: 9,
            method: "curl_easy_setopt".into(),
            packet_schema: PACKET_SCHEMA,
            const_args: vec![ConstArg {
                index: 1,
                name: String::new(),
                value: "CURLOPT_TIMEOUT".into(),
                how: "named_constant".into(),
            }],
            macro_expansion: true,
            ..Default::default()
        };
        let line = serde_json::to_string(&s).unwrap();
        let (sites, _, skipped) = parse_stream(&line);
        assert_eq!(skipped, 0);
        assert_eq!(sites.len(), 1);
        let got = &sites[0];
        assert_eq!(got.packet_schema, PACKET_SCHEMA);
        assert!(got.macro_expansion);
        assert_eq!(got.const_args.len(), 1);
        assert_eq!(got.const_args[0].index, 1);
        assert_eq!(got.const_args[0].value, "CURLOPT_TIMEOUT");
        assert_eq!(got.const_args[0].how, "named_constant");
    }

    #[test]
    fn site_kind_rides_the_stream_and_defaults_to_classic_call_site() {
        // G3: background-job sites ride the SAME Site stream,
        // distinguished by an additive `site_kind` field. Absent means the
        // classic G1 call site, so every existing stream parses unchanged;
        // a "background_job" stamp must survive parse -> serialize intact.
        // Additive default-carrying field within the unreleased v2 train:
        // deliberately NOT a schema bump.
        let stream = concat!(
            r#"{"file_path":"a.go","line_number":7,"func":"Query","client_type":"db.Pool"}"#,
            "\n",
            r#"{"file_path":"jobs.go","line_number":12,"func":"AddFunc","client_type":"github.com/robfig/cron/v3.Cron","site_kind":"background_job"}"#,
            "\n"
        );
        let (sites, _, skipped) = parse_stream(stream);
        assert_eq!(skipped, 0, "site_kind must not break parsing");
        assert_eq!(sites.len(), 2);
        let classic = serde_json::to_value(&sites[0]).unwrap();
        let job = serde_json::to_value(&sites[1]).unwrap();
        assert_eq!(
            classic["site_kind"], "",
            "absent site_kind must default to the classic G1 call site"
        );
        assert_eq!(
            job["site_kind"], "background_job",
            "a background_job stamp must round-trip through Site"
        );
    }

    #[test]
    fn v1_records_still_parse_with_v2_defaults() {
        // v2 is a strict superset of v1: an old stream (no packet_schema, no
        // const_args, no macro_expansion) parses with defaults, and a Go-style
        // present-but-null const_args does too (the nil-slice trap).
        let stream = concat!(
            r#"{"file_path":"a.go","line_number":7,"func":"Query","client_type":"db.Pool"}"#,
            "\n",
            r#"{"packet_schema":1,"file_path":"b.go","line_number":8,"func":"Do","const_args":null}"#,
            "\n"
        );
        let (sites, _, skipped) = parse_stream(stream);
        assert_eq!(skipped, 0);
        assert_eq!(sites.len(), 2);
        assert_eq!(sites[0].packet_schema, 0);
        assert!(sites[0].const_args.is_empty());
        assert!(!sites[0].macro_expansion);
        assert_eq!(sites[1].packet_schema, 1);
        assert!(sites[1].const_args.is_empty());
    }

    #[test]
    fn unknown_newer_schema_versions_are_refused_not_guessed_at() {
        // The negotiation contract: a consumer that does not know a version
        // refuses the record rather than guessing at its shape. A v3 stamp on
        // an otherwise-parseable record must land in the skipped count, and a
        // v3 repo_config must not overwrite the config either.
        let stream = concat!(
            r#"{"packet_schema":3,"file_path":"a.go","line_number":7,"func":"Query"}"#,
            "\n",
            r#"{"packet_schema":3,"kind":"repo_config","snapshot_id":"x","constructions":[{"type":"t","fields":["Timeout"]}]}"#,
            "\n",
            r#"{"packet_schema":2,"file_path":"b.go","line_number":8,"func":"Do"}"#,
            "\n"
        );
        let (sites, cfg, skipped) = parse_stream(stream);
        assert_eq!(skipped, 2, "both v3 records must be refused");
        assert_eq!(sites.len(), 1);
        assert_eq!(sites[0].id(), "b.go:8");
        assert!(
            cfg.constructions.is_empty(),
            "a repo_config from an unknown schema must not be consumed"
        );
    }

    #[test]
    fn unknown_repo_scoped_record_kinds_do_not_become_sites() {
        // The stream carries repo-scoped records tagged by `kind`
        // (repo_config today, repo_structure from the G7 retriever). A kind
        // this parser does not recognize must be routed AWAY from the site
        // list, not misparsed into an all-defaults junk Site.
        let stream = concat!(
            r#"{"file_path":"a.go","line_number":7,"func":"Query","client_type":"db.Pool"}"#,
            "\n",
            r#"{"kind":"repo_structure","snapshot_id":"x","ecosystems":[]}"#,
            "\n"
        );
        let (sites, _, skipped) = parse_stream(stream);
        assert_eq!(
            sites.len(),
            1,
            "a repo-scoped record must not become an empty Site"
        );
        assert_eq!(skipped, 0, "another record kind is not a parse failure");
    }

    #[test]
    fn framework_type_round_trips_and_is_absent_when_unset() {
        let line = r#"{"file_path":"a.py","line_number":1,"func":"get","client_type":"app.models.X.objects","framework_type":"django.db.models.Manager"}"#;
        let site: Site = serde_json::from_str(line).unwrap();
        assert_eq!(site.framework_type, "django.db.models.Manager");
        assert_eq!(
            site.spec_types().collect::<Vec<_>>(),
            vec!["django.db.models.Manager", "app.models.X.objects"]
        );
        // The identity of the site stays on the client type.
        assert_eq!(site.site_key(), "a.py:1:app.models.X.objects:get");
        let back: Site = serde_json::from_str(&serde_json::to_string(&site).unwrap()).unwrap();
        assert_eq!(back.framework_type, "django.db.models.Manager");

        // A stream from a retriever that does not emit the field.
        let plain: Site = serde_json::from_str(
            r#"{"file_path":"a.go","line_number":1,"func":"Do","client_type":"c"}"#,
        )
        .unwrap();
        assert_eq!(plain.spec_types().collect::<Vec<_>>(), vec!["c"]);
        assert!(!serde_json::to_string(&plain)
            .unwrap()
            .contains("framework_type"));
        let unresolved = Site::default();
        assert_eq!(unresolved.spec_types().collect::<Vec<_>>(), vec!["?"]);
    }

    #[test]
    fn site_kind_survives_a_parse_serialize_round_trip() {
        // G2: server-entry sites ride the SAME Site stream,
        // distinguished by the additive `site_kind` field. Losing it in
        // transit (parse -> index -> reload) would silently demote a
        // server-entry record back to a G1 call site.
        let line = concat!(
            r#"{"file_path":"routes.go","line_number":12,"func":"HandleFunc","#,
            r#""client_type":"net/http.ServeMux","site_kind":"server_entry"}"#
        );
        let (sites, _, skipped) = parse_stream(line);
        assert_eq!(skipped, 0);
        assert_eq!(sites.len(), 1);
        let back = serde_json::to_value(&sites[0]).unwrap();
        assert_eq!(
            back.get("site_kind").and_then(|v| v.as_str()),
            Some("server_entry"),
            "site_kind must survive the Site round trip"
        );
    }

    #[test]
    fn emission_site_kind_survives_the_round_trip() {
        // G4: emission-point sites ride the SAME Site stream,
        // distinguished by the additive `site_kind` field. Absent = classic G1
        // call site. The field must survive parse -> serialize, or an
        // emission packet silently becomes a call site in the next pass.
        let stream = concat!(
            r#"{"packet_schema":2,"file_path":"a.go","line_number":7,"func":"Error","client_type":"log/slog.Logger","site_kind":"emission_point"}"#,
            "\n",
            r#"{"packet_schema":2,"file_path":"b.go","line_number":8,"func":"Do","client_type":"net/http.Client"}"#,
            "\n"
        );
        let (sites, _, skipped) = parse_stream(stream);
        assert_eq!(skipped, 0);
        assert_eq!(sites.len(), 2);
        let back = serde_json::to_string(&sites[0]).unwrap();
        let v: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert_eq!(
            v.get("site_kind").and_then(|k| k.as_str()),
            Some("emission_point"),
            "site_kind must survive the round trip: {back}"
        );
        let back1 = serde_json::to_string(&sites[1]).unwrap();
        let v1: serde_json::Value = serde_json::from_str(&back1).unwrap();
        assert_eq!(
            v1.get("site_kind").and_then(|k| k.as_str()).unwrap_or(""),
            "",
            "a classic G1 site defaults to an empty site_kind"
        );
    }

    #[test]
    fn misuse_accessors_read_the_class_and_count() {
        let arg = |name: &str, value: &str| ConstArg {
            name: name.into(),
            value: value.into(),
            how: "aggregate".into(),
            ..Default::default()
        };
        let s = Site {
            client_type: "os.Remove".into(),
            site_kind: SITE_KIND_MISUSE.into(),
            const_args: vec![
                arg(CONST_ARG_MISUSE_CLASS, "discarded_error"),
                arg(CONST_ARG_MISUSE_COUNT, "3"),
            ],
            ..Default::default()
        };
        assert!(s.is_misuse_shape() && !s.is_call_site() && !s.is_emission_point());
        assert_eq!(s.misuse_class(), Some("discarded_error"));
        assert_eq!(s.misuse_count(), 3);

        let g1 = Site::default();
        assert!(!g1.is_misuse_shape());
        assert_eq!(g1.misuse_class(), None);
        assert_eq!(g1.misuse_count(), 1);
    }

    #[test]
    fn site_kind_defaults_to_the_g1_call_site() {
        // Every v1/v2 record predating the field parses as a classic G1 call
        // site: the empty default IS the G1 marker, so no schema bump is
        // needed (additive default-carrying field within the v2 train).
        let (sites, _, skipped) =
            parse_stream(r#"{"file_path":"a.go","line_number":7,"func":"Query"}"#);
        assert_eq!(skipped, 0);
        let back = serde_json::to_value(&sites[0]).unwrap();
        assert_eq!(
            back.get("site_kind").and_then(|v| v.as_str()),
            Some(""),
            "a record predating the field must parse as a G1 call site"
        );
    }

    #[test]
    fn unsized_construction_accessors_read_class_escape_and_observations() {
        let arg = |name: &str, value: &str, how: &str| ConstArg {
            name: name.into(),
            value: value.into(),
            how: how.into(),
            ..Default::default()
        };
        let s = Site {
            client_type: "database/sql.DB".into(),
            site_kind: SITE_KIND_UNSIZED.into(),
            const_args: vec![
                arg(CONST_ARG_BOUND_CLASS, "pool", "aggregate"),
                arg(CONST_ARG_BOUND_ESCAPES, "returned", "aggregate"),
                arg("SetMaxOpenConns", "cfg.Max", BOUND_HOW_NAME),
            ],
            ..Default::default()
        };
        assert!(s.is_unsized_construction() && !s.is_call_site() && !s.is_emission_point());
        assert_eq!(s.bound_class(), Some("pool"));
        assert!(s.bound_escapes());
        let seen: Vec<&str> = s.bound_observations().map(|a| a.name.as_str()).collect();
        assert_eq!(
            seen,
            ["SetMaxOpenConns"],
            "aggregate entries are not observations"
        );

        let g1 = Site::default();
        assert!(!g1.is_unsized_construction() && !g1.bound_escapes() && !g1.bound_opaque());
        assert_eq!(g1.bound_class(), None);
    }

    #[test]
    fn protective_accessors_read_the_mechanism() {
        let s = Site {
            client_type: "golang.org/x/time/rate.Limiter".into(),
            method: "Allow".into(),
            site_kind: SITE_KIND_PROTECTIVE.into(),
            const_args: vec![ConstArg {
                name: CONST_ARG_PROTECTIVE_MECHANISM.into(),
                value: "rate_limit".into(),
                how: "aggregate".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(s.is_protective_site() && !s.is_call_site() && !s.is_emission_point());
        assert_eq!(s.protective_mechanism(), Some("rate_limit"));
        let g1 = Site::default();
        assert!(!g1.is_protective_site());
        assert_eq!(g1.protective_mechanism(), None);
    }

    #[test]
    fn emission_accessors_read_the_aggregate_const_args() {
        // The category and count of an emission aggregate ride const_args
        // (how: "aggregate") rather than new fields. The accessors are the one
        // shared parser for that convention.
        let s = Site {
            file_path: "svc/log.go".into(),
            line_number: 12,
            method: "Error".into(),
            client_type: "log/slog.Logger".into(),
            site_kind: SITE_KIND_EMISSION.into(),
            const_args: vec![
                ConstArg {
                    name: CONST_ARG_EMISSION_CATEGORY.into(),
                    value: "log".into(),
                    how: "aggregate".into(),
                    ..Default::default()
                },
                ConstArg {
                    name: CONST_ARG_EMISSION_COUNT.into(),
                    value: "17".into(),
                    how: "aggregate".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        assert!(s.is_emission_point() && !s.is_call_site());
        assert_eq!(s.emission_category(), Some("log"));
        assert_eq!(s.emission_count(), 17);

        // A classic G1 site: empty kind, no category, count defaults to 1.
        let g1 = Site::default();
        assert!(g1.is_call_site() && !g1.is_emission_point());
        assert_eq!(g1.emission_category(), None);
        assert_eq!(g1.emission_count(), 1);
    }

    #[test]
    fn malformed_lines_degrade_coverage_rather_than_aborting() {
        let (sites, _, skipped) =
            parse_stream("{not json}\n{\"file_path\":\"b.go\",\"line_number\":1}\n");
        assert_eq!(sites.len(), 1);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn ctx_evidence_distinguishes_all_none_and_mixed() {
        let p = |t, d| Provenance {
            direct_callers: t,
            direct_callers_passing_bounded_ctx: d,
            ..Default::default()
        };
        assert_eq!(p(0, 0).ctx_evidence(), CtxEvidence::Unknown);
        assert_eq!(p(7, 0).ctx_evidence(), CtxEvidence::NoneBounded);
        assert_eq!(p(7, 7).ctx_evidence(), CtxEvidence::AllBounded);
        assert_eq!(
            p(7, 3).ctx_evidence(),
            CtxEvidence::Mixed {
                bounded: 3,
                total: 7
            }
        );
    }

    #[test]
    fn scope_source_spans_callers_and_callees() {
        let s = Site {
            enclosing_function_body: "body".into(),
            callers: vec![Snippet {
                source: "up".into(),
                ..Default::default()
            }],
            callees: vec![Snippet {
                source: "down".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let src = s.scope_source();
        assert!(src.contains("body") && src.contains("up") && src.contains("down"));
    }
}
