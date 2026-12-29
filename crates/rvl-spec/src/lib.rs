//! The spec cache: the asset that compounds.
//!
//! A spec answers a question about an API or a config type, not about a call
//! site. `net/http.Client.Do blocks, and a context or client config can bound
//! it` is true in every repository that imports it, so specs earned once pay
//! forever. Per-site labels are worth nothing to the next repo.
//!
//! This inverts the cost model that made the per-site scanner unaffordable.
//!
//! It also changes the risk profile, and the change is not benign. A wrong spec
//! is applied to every site using that API at once, so spec error is
//! MULTIPLIED where per-site error is isolated. Hence the confidence floor
//! below, and hence `depends` never collapsing to `yes`.

use rvl_core::{RepoConfig, Site, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub mod frames;
pub use frames::Frame;

/// A spec below this confidence does not decide anything; the site abstains.
/// Set by the multiplier, not by ordinary caution.
pub const MIN_CONFIDENCE: f64 = 0.6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Blocking {
    Yes,
    No,
    /// Conditional on the call, so the spec alone cannot settle it.
    Depends,
    Unknown,
}

/// Where a bound can come from. Only mechanisms the spec lists are searched for,
/// which is what keeps propagation from inventing bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mechanism {
    CallArg,
    Context,
    ClientConfig,
    ServerConfig,
    /// A decorator or annotation on the enclosing function bounds the call.
    Decorator,
    None,
}

/// What the LIBRARY itself does when the caller passes no explicit bound.
///
/// This is the one fact the engine can never derive from the user's code, and
/// without it the scanner was asserting it anyway: every completed search with
/// no bound printed "it can hang indefinitely", which is true of `requests`
/// (whose timeout defaults to `None`) and FALSE of every SDK that ships a
/// default — openai 3.1.0 and anthropic 0.122.0 both carry
/// `DEFAULT_TIMEOUT = Timeout(connect=5.0, read=600, write=600, pool=600)`.
///
/// Three states, deliberately distinct, because "we do not know" and "there is
/// no default" are different claims and only one of them licenses the strong
/// sentence:
///   - [`DefaultBound::Unknown`] — nobody established it. Say only what the
///     search verified about the user's code.
///   - [`DefaultBound::None`] — the library applies no default. The strong
///     claim is now EVIDENCED and may be made.
///   - [`DefaultBound::Seconds`] — the library applies its own default, which
///     is a finding of its own shape: a 600s fallback in a request path
///     exhausts workers long before it returns.
///
/// Absent from a cache means `Unknown`, so every spec authored before this
/// field existed keeps the honest wording rather than silently inheriting a
/// claim about a library nobody checked.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DefaultBound {
    #[default]
    Unknown,
    None,
    Seconds {
        /// The default bound on one attempt.
        seconds: f64,
        /// How many attempts the library makes by default. Absent reads as 1,
        /// and 1 is not written, so caches without the key are unchanged.
        /// 0 is rejected: a call is attempted at least once.
        #[serde(
            default = "one",
            skip_serializing_if = "is_one",
            deserialize_with = "at_least_one_attempt"
        )]
        attempts: u32,
    },
}

fn one() -> u32 {
    1
}

fn is_one(n: &u32) -> bool {
    *n == 1
}

fn at_least_one_attempt<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let n = u32::deserialize(deserializer)?;
    if n == 0 {
        return Err(serde::de::Error::custom(
            "attempts must be at least 1, got 0",
        ));
    }
    Ok(n)
}

impl DefaultBound {
    /// The longest a call relying on the default can wait across all of its
    /// default attempts; `None` when the library declares no default.
    pub fn total_seconds(&self) -> Option<f64> {
        match *self {
            DefaultBound::Seconds { seconds, attempts } => Some(seconds * f64::from(attempts)),
            _ => None,
        }
    }
}

/// What an API does with no explicit bound, measured for ONE package at ONE
/// exact version: an entry of [`ApiSpec::default_bounds`].
///
/// A library's default can change between releases, so a value measured on
/// one version says nothing about another. The package is spelled as the
/// ecosystem's lockfile spells it (`requests`, `github.com/jackc/pgx/v4`), or
/// `std` for the standard library; the version is one exact version, spelled
/// as the lockfile spells it (`2.34.2`, `v4.18.3`, the CPython minor `3.14`,
/// the Go release `go1.26.8`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VersionedDefaultBound {
    pub package: String,
    pub version: String,
    /// Never [`DefaultBound::Unknown`] as served: unknown means there is no
    /// entry. One that arrives anyway is skipped, never applied.
    #[serde(flatten)]
    pub bound: DefaultBound,
}

/// The version of one package a repository locks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockedVersion {
    /// Nothing in the repository names the version.
    Unknown,
    One(String),
    /// The repository locks more than one version, so no single default is
    /// the one its calls get.
    Several(Vec<String>),
}

/// The default bound of an API for the version a repository locks.
#[derive(Debug, Clone, PartialEq)]
pub enum VersionedDefault {
    /// The entry whose package and version equal the locked version.
    Measured {
        package: String,
        version: String,
        bound: DefaultBound,
    },
    /// No entry for what the repository locks. Another version's value is
    /// never applied in its place.
    NotMeasured {
        package: String,
        locked: LockedVersion,
    },
}

/// WHY a call blocks: because bounding it was forgotten, or because waiting
/// IS the job.
///
/// `blocking = yes` plus `bounded_by = [none]` conflates two situations a
/// reader needs kept apart, and the corpus proves it: `requests.post` (an
/// actionable defect — I/O that should carry a timeout and does not) and
/// `uvicorn.run` (the server main loop, which blocks until the process is
/// killed, by design) carried the SAME two fields and so rendered the same
/// complaint.
///
/// This is that vocabulary.
///
/// TWO STATES, NOT THREE — deliberately unlike [`DefaultBound`], where
/// "unknown" and "none" license DIFFERENT sentences and so both had to exist.
/// Here "nobody asked" and "asked, and it is not by design" license the same
/// output: surface the finding exactly as today. A third state would be a
/// distinction the renderer could not honor, and every state that is not
/// `ByDesign` must fail safe to surfacing anyway — because a wrong by-design
/// marker HIDES a real defect, which is strictly worse than the noise it
/// removes. So the default is the safe one and the payload rides the one
/// variant that changes behaviour.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlockingIntent {
    /// The call is MEANT to block indefinitely. There is no deadline to add,
    /// so there is no remediation to ask for.
    ///
    /// `role` is serde-defaulted so a `{"kind":"by_design"}` with no role
    /// degrades to [`DesignRole::Unrecognized`] — which suppresses nothing —
    /// instead of failing `SpecCache::load` for the whole artifact. The
    /// publish guard rejects that shape at authoring time; this is what
    /// happens if one reaches a binary anyway.
    ByDesign {
        #[serde(default)]
        role: DesignRole,
    },
    /// Blocking is a means to an end here: the call waits because it is doing
    /// I/O, and a bound belongs on it. The ordinary case, the serde default,
    /// and what an absent field means — so every cache authored before this
    /// existed behaves EXACTLY as it does today.
    ///
    /// `#[serde(other)]` as well as `#[default]`: a future `kind` this binary
    /// has never heard of lands here rather than failing `SpecCache::load` for
    /// the whole artifact, and lands on the side that still reports the
    /// finding. Forward compatibility that fails safe in the same direction.
    /// (Serde requires the catch-all to be the LAST variant, which is why the
    /// default is written second.)
    #[default]
    #[serde(other)]
    Incidental,
}

/// The closed vocabulary of reasons a call legitimately blocks forever.
///
/// Closed on purpose. Extending this list is a deliberate code change with the
/// same review as any other spec semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesignRole {
    /// A server's own main loop: `uvicorn.run`, `app.run`, `srv.Serve`. It
    /// returns when the process is shut down and not before.
    ServerMainLoop,
    /// An event/scheduler loop run to completion: `loop.run_forever`.
    EventLoop,
    /// A blocking take from a queue or channel, where waiting for the next
    /// item IS the contract.
    BlockingQueue,
    /// A write to a process stream (`sys.stdout.write`, `sys.stderr.write`).
    /// It can technically block on a full pipe; a timeout is not the remedy
    /// and a finding on every log line is noise, not signal.
    StreamWrite,
    /// A role this binary does not recognize — only reachable by reading a
    /// NEWER corpus than the binary. Treated as not-by-design everywhere, so
    /// an unknown role reports the finding exactly as today: an old binary may
    /// print noise, but it may never hide a defect. The publish guard rejects
    /// this spelling at authoring time, so it cannot be chosen deliberately.
    #[serde(other)]
    Unrecognized,
}

/// The DEFAULT role is the unrecognized one, which is the only defensible
/// choice: a role that was never stated must not be filled in with a guess
/// that suppresses a finding. Every unstated, unreadable or future value lands
/// on "report it as before".
impl Default for DesignRole {
    fn default() -> Self {
        DesignRole::Unrecognized
    }
}

/// Marker that opens the propagation reason for a by-design site. The
/// propagation layer's reason strings are a consumed CONTRACT (coverage
/// bucketing string-matches them), so the format is defined here, next to the
/// [`by_design_label`] that reads it back, rather than spelled twice.
pub const BY_DESIGN_PREFIX: &str = "blocks by design: ";

/// Separates the class label from the explanation inside a by-design reason.
const BY_DESIGN_SEP: &str = " \u{2014} ";

impl DesignRole {
    /// How the role reads in a sentence.
    pub fn label(self) -> &'static str {
        match self {
            DesignRole::ServerMainLoop => "server main loop",
            DesignRole::EventLoop => "event loop",
            DesignRole::BlockingQueue => "blocking queue wait",
            DesignRole::StreamWrite => "stream write",
            DesignRole::Unrecognized => "unrecognized",
        }
    }
}

impl BlockingIntent {
    /// The role when this spec declares the call blocks by design, and the
    /// binary recognizes the role. `Unrecognized` answers `None` — the whole
    /// point of the fallback variant is that it must not suppress anything.
    pub fn by_design_role(self) -> Option<DesignRole> {
        match self {
            BlockingIntent::ByDesign { role } if role != DesignRole::Unrecognized => Some(role),
            _ => None,
        }
    }
}

/// The `<class> (<role>)` label out of a by-design reason, or None if the
/// reason is not one. The inverse of the format `spec_gate` writes, kept
/// beside it so the two cannot drift.
pub fn by_design_label(reason: &str) -> Option<&str> {
    let rest = reason.strip_prefix(BY_DESIGN_PREFIX)?;
    Some(rest.split(BY_DESIGN_SEP).next().unwrap_or(rest))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSpec {
    #[serde(rename = "type")]
    pub type_name: String,
    pub method: String,
    pub blocking: Blocking,
    #[serde(default)]
    pub bounded_by: Vec<Mechanism>,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
    #[serde(default)]
    pub site_count: u32,
    /// Which site kinds this spec governs (G3). Empty — every
    /// spec authored before site kinds existed — means the classic G1 client
    /// call site only (`Site::site_kind == ""`), so no existing spec silently
    /// widens onto job-registration sites. A spec that re-applies timeout/
    /// retry judgment at job altitude declares `["background_job"]`; one
    /// governing both altitudes lists both `""` and `"background_job"`.
    #[serde(default)]
    pub site_kinds: Vec<String>,
    /// Values of THIS API's call-argument timeout that mean "no bound".
    /// Library knowledge, so it lives in the spec and never in
    /// propagation: `requests.get(timeout=None)` blocks forever,
    /// `socket.settimeout(0)` is non-blocking rather than bounded,
    /// `CURLOPT_TIMEOUT 0` never times out, JDBC's `setQueryTimeout(0)` means
    /// no limit. Which token carries that meaning differs per API, so the
    /// answer belongs to the API's own spec.
    ///
    /// Empty — every spec authored before this field existed — leaves the
    /// call-arg mechanism exactly as it was: a named timeout argument credits
    /// a whole-call bound. Declaring values makes the mechanism VALUE-AWARE
    /// (see the propagation arm), which is the only way a resolved sentinel
    /// stops reading as a bound.
    ///
    /// Values are the packet's canonical source-level rendering (`"0"`,
    /// `"None"`, `"-1"`, `"DateTime.MaxValue"`), string-compared like
    /// [`ConfigExpect::Equals`].
    #[serde(default)]
    pub unbounded_sentinels: Vec<String>,
    /// What this API does with NO explicit bound from the caller.
    /// Serde-defaulted to [`DefaultBound::Unknown`]: every
    /// cache predating the field parses unchanged, and a cache carrying the
    /// field loads in an earlier binary with the field ignored — additive in
    /// both directions, so the envelope schema version does not move.
    ///
    /// It is DISPLAY knowledge, not verdict knowledge. Propagation still
    /// resolves a call with no bound in user code exactly as it did; what
    /// changes is that the sentence describing it can no longer claim a
    /// library behaviour nobody verified.
    #[serde(default)]
    pub default_bound: DefaultBound,
    /// The default bound per package and exact version (envelope schema 2).
    /// When it carries an entry, [`ApiSpec::default_bound`] is not read: see
    /// [`ApiSpec::default_for`]. Empty, which schema 2 serves by omitting the
    /// key, means not measured for any version; a schema 1 cache never
    /// carries it. Unlike [`ApiSpec::default_bound`], a bound in seconds at
    /// the locked version bounds a call nothing else bounds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_bounds: Vec<VersionedDefaultBound>,
    /// Whether blocking here is the POINT of the call.
    /// Serde-defaulted to [`BlockingIntent::Incidental`]: every cache
    /// predating the field parses unchanged and keeps reporting exactly what
    /// it reports today, and a cache carrying the field loads in an earlier
    /// binary with the field ignored — additive in both directions, so the
    /// envelope schema version does not move.
    ///
    /// Unlike [`ApiSpec::default_bound`] this IS verdict knowledge: a
    /// by-design call is not-applicable to the deadline control, the same way
    /// a non-blocking call is, because there is no bound to add. The
    /// suppression is one-directional by construction — only an explicit,
    /// recognized `ByDesign` removes a row, so the failure mode of every
    /// missing, malformed or future value is the noise this field exists to
    /// remove, never a hidden defect.
    #[serde(default)]
    pub blocking_intent: BlockingIntent,
    /// The authorer-assigned I/O family of this API's client,
    /// read by [`SpecCache::call_family`]. Same wire contract as
    /// [`ConfigSpec::family`]: absent, unreadable or unknown is `None`, which
    /// falls back to the keyword classifier.
    #[serde(
        default,
        deserialize_with = "lenient_family",
        skip_serializing_if = "Option::is_none"
    )]
    pub family: Option<Family>,
    /// The constructor argument that gives this API's RECEIVER a finite
    /// capacity, when the call blocks only because that capacity is full.
    /// `queue.Queue.put` "blocks until a free slot is
    /// available if the queue is full", and a `queue.Queue()` built with no
    /// `maxsize` is never full: the spec's premise cannot occur at that site,
    /// and reporting a missing deadline there is a false violation.
    ///
    /// Library knowledge, like [`ApiSpec::unbounded_sentinels`], so it is
    /// declared here and never guessed by propagation. `None` -- every spec
    /// authored before the field existed -- changes nothing. Skipped on
    /// serialization when absent so such a spec round-trips byte for byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_arg: Option<CapacityArg>,
}

/// Where a receiver's constructor takes its capacity: see
/// [`ApiSpec::capacity_arg`]. The contract is the one Python's queue family
/// documents: a positive integer is a finite capacity, so the call can block;
/// the argument absent, zero or negative means no limit, so it cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityArg {
    /// The keyword the argument is passed by (`maxsize`).
    pub name: String,
    /// Its zero-based position when passed positionally (`queue.Queue(10)`).
    /// Absent for a keyword-only argument.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<usize>,
}

impl ApiSpec {
    /// The default bound for the version the repository locks, read from
    /// [`ApiSpec::default_bounds`]. `locked` answers the locked version of a
    /// package the entries name.
    ///
    /// `None` when the spec carries no entry, which is every spec of a schema
    /// 1 cache: the caller reads [`ApiSpec::default_bound`] as before. With
    /// entries, only the one whose package and version equal the locked
    /// version applies; an unknown version, a version no entry names, or two
    /// locked versions are [`VersionedDefault::NotMeasured`].
    pub fn default_for(&self, locked: impl Fn(&str) -> LockedVersion) -> Option<VersionedDefault> {
        let entries: Vec<&VersionedDefaultBound> = self
            .default_bounds
            .iter()
            .filter(|e| e.bound != DefaultBound::Unknown)
            .collect();
        let mut packages: Vec<&str> = Vec::new();
        for e in &entries {
            if !packages.contains(&e.package.as_str()) {
                packages.push(&e.package);
            }
        }
        // One package per spec is the usual case. With several, the one the
        // repository locks is the one its calls run.
        let looked: Vec<(&str, LockedVersion)> = packages.iter().map(|p| (*p, locked(p))).collect();
        let (package, version) = looked
            .iter()
            .find(|(_, v)| *v != LockedVersion::Unknown)
            .or_else(|| looked.first())?
            .clone();
        if let LockedVersion::One(v) = &version {
            if let Some(e) = entries
                .iter()
                .find(|e| e.package == package && e.version == *v)
            {
                return Some(VersionedDefault::Measured {
                    package: package.to_string(),
                    version: v.clone(),
                    bound: e.bound,
                });
            }
        }
        Some(VersionedDefault::NotMeasured {
            package: package.to_string(),
            locked: version,
        })
    }

    /// Whether `value` is a declared unbounded sentinel for this API.
    ///
    /// Comparison is trimmed and ASCII-case-insensitive, deliberately more
    /// forgiving than exact equality: a loose match errs toward NOT crediting
    /// a bound, and on a safety property that is the only direction it is safe
    /// to be wrong in. A spec that declares nothing matches nothing, so the
    /// pre-sentinel behaviour is unchanged rather than merely similar.
    pub fn is_unbounded_sentinel(&self, value: &str) -> bool {
        let v = value.trim();
        self.unbounded_sentinels
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(v))
    }

    /// Whether this spec governs a site of `site_kind`. The applicability
    /// mechanism for job-altitude re-application: the JUDGMENT machinery is
    /// unchanged, a spec merely declares which altitudes it covers.
    pub fn applies_to(&self, site_kind: &str) -> bool {
        if self.site_kinds.is_empty() {
            return site_kind.is_empty();
        }
        self.site_kinds.iter().any(|k| k == site_kind)
    }
}

/// What a config field actually bounds. The distinction is load-bearing: a
/// transport setting only dial and TLS-handshake timeouts bounds the connection
/// phase and leaves the response read unbounded, so calling it "bounded" is a
/// false pass. `net/http.Server` specced phase_only for the same reason:
/// WriteTimeout deadlines the connection write and never cancels the request
/// context, so the handler goroutine and its query keep running.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bounds {
    WholeCall,
    PhaseOnly,
    Unrelated,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    ThisClient,
    ServedRequests,
    None,
}

/// A coarse client-I/O family.
///
/// Classified mechanically from the type name (like `scope_of`), and
/// deliberately CONSERVATIVE: only strong, well-known markers classify; an
/// unrecognised type returns `None` and never borrows another family's bound —
/// a finding is left for a human rather than risk a cross-family false pass.
/// An authorer-assigned tag on the spec (`family`) takes
/// precedence where one exists; this keyword classifier is the fallback for
/// every spec without one — see an earlier change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Database,
    Http,
    Cache,
    Rpc,
    #[serde(rename = "queue")]
    MessageQueue,
}

impl Family {
    /// The authored spelling of a family (`database`, `http`, `cache`, `rpc`,
    /// `queue`), or `None` for anything else. A closed vocabulary, matched
    /// exactly: a near-miss must not be guessed into a family, because the
    /// family is what licenses borrowing another client's bound.
    pub fn from_tag(tag: &str) -> Option<Family> {
        match tag {
            "database" => Some(Family::Database),
            "http" => Some(Family::Http),
            "cache" => Some(Family::Cache),
            "rpc" => Some(Family::Rpc),
            "queue" => Some(Family::MessageQueue),
            _ => None,
        }
    }
}

/// Read an authored `family` without ever failing the artifact. A value this
/// binary does not recognise — a family added by a newer corpus, a null, a
/// non-string — becomes `None`, which is the keyword fallback: the spec
/// behaves as if the tag were absent instead of failing `SpecCache::load` for
/// every spec in the file.
fn lenient_family<'de, D>(d: D) -> Result<Option<Family>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(d)?;
    Ok(v.as_str().and_then(Family::from_tag))
}

/// Classify a client type into an I/O family, or `None` if unrecognised.
pub fn client_family(type_name: &str) -> Option<Family> {
    let t = type_name.to_ascii_lowercase();
    let has = |ks: &[&str]| ks.iter().any(|k| t.contains(k));
    // Database: ORMs, query builders, drivers, pools. Strong markers only —
    // bare "pool"/"pg" are excluded because a non-DB connection pool must not
    // borrow a DB timeout (false-negative risk the soundness pin forbids).
    if has(&[
        "typeorm",
        "kysely",
        "sequelize",
        "prisma",
        "mongoose",
        "mongodb",
        "datasource",
        "queryrunner",
        "pgxpool",
        "pgpool",
        "database/sql",
        "sqlplugin",
        "gocql",
        "xorm",
        "postgres",
        "mysql",
        "sqlite",
        "mssql",
        "cassandra",
        "clickhouse",
        "dynamodb",
    ]) {
        return Some(Family::Database);
    }
    if has(&["redis", "memcache", "ioredis", "valkey"]) {
        return Some(Family::Cache);
    }
    if has(&["grpc", "twirp", "thrift"]) {
        return Some(Family::Rpc);
    }
    if has(&[
        "amqp", "kafka", "rabbitmq", "sqs", "bullmq", "pubsub", "nats",
    ]) {
        return Some(Family::MessageQueue);
    }
    if has(&[
        "http",
        "axios",
        "gaxios",
        "got",
        "undici",
        "node-fetch",
        "httpclient",
        "restclient",
    ]) {
        return Some(Family::Http);
    }
    None
}

/// A G4 emission spec: what a matched emission aggregate MEANS
/// for an observability control. Like every spec, this is library/judgment
/// knowledge kept out of the retrievers: the emitter reports "17 slog.Logger
/// log calls in this function" and only a spec says that counts as error
/// monitoring, tracing, or neither.
///
/// `role` is what a match implies for the control:
///   - `"satisfies"`: presence of this emission shape is evidence the control
///     is implemented (a sentry capture for RC-027, an otel span for RC-046).
///   - `"violates"`: presence of this shape is evidence of a gap (an
///     `except_handler`/`catch_clause`/`recover_block` aggregate — an error
///     path that swallows with no capture or log emission).
///   - `"anchor"`: this CLIENT type marks a G1 call site the control governs
///     (RC-061: the LLM SDK call whose surroundings must emit telemetry).
///
/// A role this consumer does not recognize matches nothing — additive
/// degradation, mirroring `ConstArg::how`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmissionSpec {
    /// The identity the emitter stamped: a telemetry framework
    /// (`log/slog.Logger`, `winston.Logger`, `logging.Logger`), an
    /// error-path construct (`except_handler`), or — for `role: "anchor"` —
    /// a G1 client type (`openai.OpenAI`).
    #[serde(rename = "type")]
    pub type_name: String,
    /// The emission category the aggregate carries (`log` | `trace` |
    /// `error_capture`); empty for `anchor` specs, which match call sites.
    #[serde(default)]
    pub category: String,
    /// The control this spec serves: RC-027, RC-046, or RC-061.
    pub control: String,
    /// `satisfies` | `violates` | `anchor` — see the type docs.
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
}

/// A construction-bound spec: which setters and options BOUND an object of
/// this type, for the unsized-construction lane (connection pools, queues,
/// caches, whole-body reads).
///
/// The retriever reports what it saw in the constructing function
/// (`SetMaxOpenConns`, `maxsize`, `io.LimitReader`). Only this spec says
/// which of those names is a bound, which values of it mean "no limit", and
/// which control a construction with no bound violates. A site whose type and
/// class no spec names is not judged.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConstructionBoundSpec {
    /// The identity the retriever stamped on the construction
    /// (`database/sql.DB`, `queue.Queue`, `io.ReadAll`).
    #[serde(rename = "type")]
    pub type_name: String,
    /// `pool` | `queue` | `cache` | `read`.
    pub class: String,
    /// The control an unbounded construction of this type violates.
    pub control: String,
    /// Observation names that bound the object. A positional constructor
    /// argument is named `arg<N>` (`arg0`), a keyword by its keyword, a
    /// setter by its method name, a wrapping call by its qualified name.
    #[serde(default)]
    pub bounded_by: Vec<String>,
    /// Renderings of a bound's value that mean "no limit" (`0`, `-1`,
    /// `None`). Compared only against a value the retriever resolved: a
    /// non-constant is a name, and a name is credited as a bound.
    #[serde(default)]
    pub unbounded_values: Vec<String>,
    /// Whether the library's DEFAULT is a finite bound, so a construction
    /// that sets none of `bounded_by` is still bounded (`lru_cache` keeps 128
    /// entries, SQLAlchemy's pool holds 5 connections). Absent is `false`: the
    /// default is no limit.
    #[serde(default)]
    pub default_bounded: bool,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
}

/// What a client's configuration TYPE proves about the calls made through it.
///
/// The key is a type, but the bound almost always lives in a FIELD of it that
/// is optional at construction: `net/http.Client` is bounded end to end by
/// `Timeout`, and an `http.Client{}` with no `Timeout` blocks forever. A spec
/// that names the type and not the field therefore cannot be checked against a
/// construction, and crediting it anyway is exactly how an empty client
/// literal satisfied the timeout control. Two fields close that
/// gap, one per honest answer: `fields` names the field the bound lives in,
/// and `default_bound` records that the library bounds the type on its own
/// (`System.Net.Http.HttpClient` at 100s), so the bare type is the evidence.
/// A whole-call `this_client` spec that says neither is credited for nothing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigSpec {
    #[serde(rename = "type")]
    pub type_name: String,
    pub bounds: Bounds,
    pub scope: Scope,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
    /// The fields of `type` whose being SET at construction carries `bounds`
    /// (`["Timeout"]` for `net/http.Client`). Empty for specs authored before
    /// the field existed and for types bounded by default; see
    /// [`ConfigSpec::names_no_bounding_field`] for what that costs a
    /// whole-call `this_client` spec. Skipped on serialization when empty so
    /// a legacy spec round-trips byte for byte.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// What the type does with NO field set, in the same three states as
    /// [`ApiSpec::default_bound`]: `Seconds` means the library bounds every
    /// call through the type on its own, so constructing it IS the evidence;
    /// `None` means it applies no default and the bound lives in `fields`;
    /// `Unknown` is every spec authored before the field existed, which keeps
    /// the honest wording -- nobody checked, so the bare type proves nothing.
    #[serde(default)]
    pub default_bound: DefaultBound,
    /// Values of a field in `fields` that mean NO bound, the same idea as
    /// [`ApiSpec::unbounded_sentinels`] for arguments: `http.Client{Timeout: 0}`
    /// blocks forever, `Timeout=None` and `.timeout(Duration.ZERO)` likewise.
    /// A construction that sets a named field to one of these is positive
    /// evidence of unboundedness, not evidence of a bound. Library knowledge,
    /// so it is read off the spec and never guessed; a spec that declares
    /// none credits any set value, as it did before the field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unbounded_sentinels: Vec<String>,
    /// Runtime-only overlay state: never emitted by the factory, skipped on
    /// serialization, and used to carry the policy provenance into the
    /// finding's reason.
    #[serde(default, skip_serializing)]
    pub declared: bool,
    /// The authorer-assigned I/O family of this client type.
    /// The factory knows what a type IS; the keyword classifier only knows
    /// what its name looks like, so it misses a bare `Repository` or a
    /// re-exported `QueryRunner`. When present the tag wins; absent — every
    /// spec authored before the field existed, and every `.revelara.yaml`
    /// declaration — falls back to [`client_family`], so those behave exactly
    /// as they did. Additive in both directions: the envelope schema version
    /// does not move, and a legacy spec round-trips byte for byte.
    #[serde(
        default,
        deserialize_with = "lenient_family",
        skip_serializing_if = "Option::is_none"
    )]
    pub family: Option<Family>,
}

impl ConfigSpec {
    /// The family this type's bound may broaden to: the authored tag, else
    /// the keyword classifier, else none (never a basis for broadening).
    pub fn family_or_classified(&self) -> Option<Family> {
        self.family.or_else(|| client_family(&self.type_name))
    }

    /// A whole-call `this_client` spec keyed on a bare type: it asserts that
    /// constructing the type bounds every call through it, without saying
    /// which field carries the bound or that the library bounds it by
    /// default. No construction can corroborate or refute such a spec, so the
    /// consumer must not credit it: an `http.Client{}` with no `Timeout`
    /// satisfied under exactly this shape. A declared (`.revelara.yaml`) bound
    /// is exempt: it is an explicit operator claim about the type as deployed,
    /// not a claim about a field.
    pub fn names_no_bounding_field(&self) -> bool {
        self.bounds == Bounds::WholeCall
            && self.scope == Scope::ThisClient
            && !self.declared
            && self.fields.is_empty()
            && !matches!(self.default_bound, DefaultBound::Seconds { .. })
    }

    /// Whether `value` is a declared unbounded sentinel for a field of this
    /// type. Same trimmed, ASCII-case-insensitive comparison as
    /// [`ApiSpec::is_unbounded_sentinel`], and for the same reason: a loose
    /// match errs toward NOT crediting a bound.
    pub fn is_unbounded_sentinel(&self, value: &str) -> bool {
        let v = value.trim();
        self.unbounded_sentinels
            .iter()
            .any(|s| s.trim().eq_ignore_ascii_case(v))
    }
}

/// Whether the control governs a scope at all. Judged once per scope class,
/// not per site: five answers cover every repository.
///
/// A migration may relax statement_timeout for DDL and still needs SOME bound,
/// so "no bound of any kind" is a finding. A backfill is not exempt for being
/// a backfill: it can saturate the database it reads, and a hang is expensive
/// when the work is not retryable or rollbackable.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeSpec {
    pub scope: String,
    /// False means the control does not apply here and the site satisfies by
    /// non-applicability.
    pub applies: bool,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
}

/// What satisfies a config-key spec. This is the factory's authoring grammar
/// for the G6 config lane, deliberately small and enumerable: every variant is
/// auditable by reading it, and there is no user-supplied regex to reason
/// about. Patterns are NAMED and resolved by the scanner (see the config
/// lane's pattern table); a name this binary does not know yields an
/// abstention, never a guess — that is how a spec authored for a newer scanner
/// degrades safely on an older one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfigExpect {
    /// An EXPLICIT setting must be present in the repo. A platform default
    /// governing the key does not count: the control asks for an authored
    /// bound, and "the platform picked one for you" is the finding.
    Present,
    /// The key must NOT be set: any authored occurrence is the finding, and a
    /// platform default governing it satisfies. The complement of `Present`,
    /// for a setting or a construction that is wrong whatever its value: a DES
    /// cipher, `ssl.CERT_NONE`. Value-bearing variants cannot say it, since
    /// what is wrong is that the key appears at all.
    Absent,
    /// The resolved value must equal `value` (string-compared on the packet's
    /// canonical rendering).
    Equals { value: String },
    /// The resolved value must be one of `values`.
    OneOf { values: Vec<String> },
    /// The resolved value must match the NAMED pattern (e.g. "sha40" = a full
    /// 40-hex-char commit SHA, the action-pinning control).
    Pattern { name: String },
    /// The resolved value, parsed as a number, must be >= `value`.
    ///
    /// WHY THIS EXISTS RATHER THAN one_of. "replicas >= 2" was previously
    /// unstatable: `equals("1")` is backwards, since an expectation flags what
    /// does NOT match and would fire on every correctly-sized workload, and
    /// `one_of(["2","3",...])` breaks at any count outside the list. Authoring
    /// the class anyway produced the inversion, where a presence
    /// check on a PodDisruptionBudget PASSED the exact configuration that pins
    /// disruptionsAllowed at 0 and blocks node drain forever.
    ///
    /// A value that does not parse as a number ABSTAINS rather than failing:
    /// an unresolved template or an unexpected unit is not evidence of a
    /// violation.
    AtLeast { value: f64 },
    /// The resolved value, parsed as a number, must be <= `value`.
    AtMost { value: f64 },
    /// The resolved value must NOT equal `value`.
    ///
    /// The complement `equals` and `one_of` cannot state: "not the default
    /// Argo CD project" has no enumerable satisfying set, and a Flux
    /// `remediation.retries` of `-1` (remediate forever) is the strongest
    /// setting, which `at_least 1` flagged. `not_equals "0"` says both.
    NotEquals { value: String },
    /// The resolved value, parsed as a duration, must be >= `value`.
    ///
    /// Both sides are duration strings in the Go / Prometheus grammar
    /// (`30s`, `10m`, `1h30m`, `2d`), which is what Flux intervals and alert
    /// `for:` clauses are authored in. `at_least` cannot judge them: `10m` is
    /// not a number, and a bare number carries no unit. A value or a bound
    /// that is not a duration ABSTAINS, the same rule as `at_least`.
    DurationAtLeast { value: String },
    /// The resolved value, parsed as a duration, must be <= `value`.
    DurationAtMost { value: String },
    /// `then` is expected ONLY WHERE `guard` holds.
    ///
    /// WHY THIS EXISTS. Some controls are true of a subset of the units a key
    /// appears on, and the unconditional form is wrong on the rest. A
    /// `workflow.concurrency` spec was rejected for exactly this: a concurrency
    /// group matters on a workflow that publishes or deploys, and demanding it
    /// of every lint workflow is noise that teaches people to waive the class.
    ///
    /// The guard is judged against a PREDICATE the retriever emitted for the
    /// packet's unit, never against the packet's own value. Where the guard
    /// does not hold the control does not apply (not-applicable, not
    /// satisfied). Where the retriever emitted no such predicate the lane
    /// ABSTAINS: a spec whose guard this scanner cannot read must not fire
    /// unconditionally, and must not be silently dropped either.
    When {
        guard: ConfigGuard,
        then: Box<ConfigExpect>,
    },
    /// A `kind` this binary does not know. The one key abstains instead of
    /// the whole artifact failing to parse, so an expectation added by a
    /// newer scanner degrades the way an unknown pattern name does. Binaries
    /// that predate this variant still reject unknown kinds outright: an
    /// artifact must not carry a kind older than its scanner floor.
    #[serde(other)]
    Unknown,
}

/// The condition of a [`ConfigExpect::When`]: it holds when the predicate
/// `key` carries at least one of `any_of`. A predicate is a SET of values
/// (the events that trigger a workflow), so membership is the one comparison;
/// a boolean predicate is the set `["true"]` or `["false"]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigGuard {
    /// The predicate key within the spec's format, e.g. "workflow.triggers".
    pub key: String,
    pub any_of: Vec<String>,
}

/// A spec about one config key in one config format — the G6 analog of
/// [`ApiSpec`]. It answers a question about the FORMAT ("a GitHub Actions job
/// without an explicit timeout-minutes runs under the 6h platform default"),
/// never about a repository, so it is earned once and applies everywhere.
///
/// Unlike the call-site lane, where class judgment (severity/fix) lives in a
/// separate judgment file, a config-key spec IS its finding class: one spec is
/// one reader-facing class, so severity and fix ride on the spec. Empty means
/// unjudged, and unjudged findings surface as advisory, never blocking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigKeySpec {
    /// The config format id, e.g. "github-actions", "gitlab-ci".
    pub format: String,
    /// The canonical key identity within the format, e.g. "job.timeout-minutes".
    pub key: String,
    pub expect: ConfigExpect,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
    /// The control this key evidences (e.g. "RC-013"), empty if unmapped.
    #[serde(default)]
    pub control: String,
    /// Judged severity: high | medium | low | "" (unjudged).
    #[serde(default)]
    pub severity: String,
    /// Suggested fix for the explain view.
    #[serde(default)]
    pub fix: String,
    /// When a violation may block: empty, by its severity alone;
    /// [`GATE_INTRODUCED`], only where a change introduces it;
    /// [`GATE_SERVICE`], there and in a service repository. A value this
    /// binary does not know never blocks, so a gate added by a newer scanner
    /// degrades to advisory rather than to blocking every finding.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gate: String,
}

/// The [`ConfigKeySpec::gate`] under which a violation blocks only in a
/// change-scoped scan, and only at a site the change adds. The same rule's
/// violations that already exist stay advisory.
pub const GATE_INTRODUCED: &str = "introduced";

/// The [`ConfigKeySpec::gate`] that blocks what [`GATE_INTRODUCED`] blocks
/// and, in a repository rvl reads as a service (a server entry point and a
/// deployment manifest, no tool marker), every violation at severity `high`,
/// the ones already there included. In a tool, a library or a repository it
/// cannot tell, it is [`GATE_INTRODUCED`].
pub const GATE_SERVICE: &str = "service";

/// The `kind` of a [`ServerSpec`]: route paths that count as a health-check
/// endpoint (RC-020).
pub const SERVER_KIND_HEALTH_PATH: &str = "health_path";
/// The `kind` of a [`ServerSpec`]: middleware/handler identities that
/// rate-limit (RC-069).
pub const SERVER_KIND_RATE_LIMIT: &str = "rate_limit_middleware";
/// The `kind` of a [`ServerSpec`]: middleware/handler identities that provide
/// a degraded-response path (RC-018, the G2 half).
pub const SERVER_KIND_DEGRADED_RESPONSE: &str = "degraded_response";

/// A spec for a control that rides the G2 server-entry lane.
///
/// Unlike an [`ApiSpec`] (a question about one API), a server spec carries the
/// JUDGEMENT patterns the server-entry evaluator matches against the
/// inventoried registrations: which route paths count as a health endpoint,
/// which middleware identities rate-limit, which provide degraded responses.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerSpec {
    /// Control code this spec serves ("RC-020" | "RC-069" | "RC-018").
    pub control: String,
    /// What the patterns match (`SERVER_KIND_*`). A string, not an enum, so a
    /// future factory adding a kind degrades to an ignored spec rather than a
    /// cache-wide parse failure.
    #[serde(default)]
    pub kind: String,
    /// Case-insensitive match targets: route paths for `health_path`,
    /// identity substrings for the middleware kinds.
    #[serde(default)]
    pub patterns: Vec<String>,

    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
}

/// What a DECORATOR's own arguments mean, keyed on the decorator's identity.
///
/// The decorator mechanism is AMBIENT: `@shared_task(time_limit=120)` bounds
/// every call in the task, so propagation credits it for any blocking site
/// whatever the site's own [`ApiSpec`] lists. That is also why the values that
/// switch such a bound off cannot ride the site's spec the way
/// [`ApiSpec::unbounded_sentinels`] do for call arguments -- a DB call inside a
/// celery task has no reason to mention celery. They belong to the decorator,
/// and this is the spec that carries them: `celery.shared_task` declares
/// `time_limit=0` and `time_limit=None` as "no limit".
///
/// The retrievers emit decorators as raw text, so the only identity a
/// decorator carries is the callable as written (`@shared_task(`,
/// `@app.task(`). A spec governs the decorators whose written callable ends in
/// one of `names`. That is loose -- another library's `@x.task` matches a
/// celery spec naming `task` -- and deliberately so: the only effect of a
/// match is that a sentinel value stops crediting a bound, which errs toward
/// NOT crediting one, the only safe direction on this property.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoratorSpec {
    /// The decorator's library identity (`celery.shared_task`), the merge key.
    pub identity: String,
    /// The written callable's last dotted segment this spec governs
    /// (`shared_task`, `task`).
    #[serde(default)]
    pub names: Vec<String>,
    /// Values of a bounding keyword argument (`time_limit`, `timeout`, ...)
    /// that mean NO bound. Compared like [`ApiSpec::is_unbounded_sentinel`].
    #[serde(default)]
    pub unbounded_sentinels: Vec<String>,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
}

/// The top-level keys a spec payload may carry: the [`SpecFile`] sections and
/// the `frames` section [`frames::parse`] reads. A key outside this list is
/// skipped by the loader, so a file built in another shape loads as empty.
pub const SECTIONS: &[&str] = &[
    "apis",
    "configs",
    "scopes",
    "config_keys",
    "server",
    "emissions",
    "construction_bounds",
    "decorators",
    "misuse_shapes",
    "control_factors",
    "frames",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpecFile {
    #[serde(default)]
    pub apis: Vec<ApiSpec>,
    #[serde(default)]
    pub configs: Vec<ConfigSpec>,
    #[serde(default)]
    pub scopes: Vec<ScopeSpec>,
    /// G6 config-lane specs. Serde-defaulted: caches predating the lane parse
    /// unchanged, and an old binary ignores the section (serde skips unknown
    /// fields), so the envelope schema version does not move.
    #[serde(default)]
    pub config_keys: Vec<ConfigKeySpec>,
    /// G2 server-entry control specs. Defaults empty: every cache predating
    /// the lane still loads, and the evaluator abstains without specs.
    #[serde(default)]
    pub server: Vec<ServerSpec>,
    /// G4 emission specs. Additive with a carrying default: every pre-G4
    /// cache loads with an empty list, and a cache carrying entries loads in
    /// a pre-G4 consumer with the field ignored — compatible both ways.
    #[serde(default)]
    pub emissions: Vec<EmissionSpec>,
    /// Construction-bound specs. Additive both ways, like the sections
    /// above: a cache without it judges no construction.
    #[serde(default)]
    pub construction_bounds: Vec<ConstructionBoundSpec>,
    /// Decorator-identity specs. Additive both ways, like the
    /// sections above: a cache without it declares no decorator sentinels,
    /// so every decorator bound is credited exactly as before.
    #[serde(default)]
    pub decorators: Vec<DecoratorSpec>,
    /// Misuse-shape specs. Additive both ways, like the sections above: a
    /// cache without it judges no misuse shape.
    #[serde(default)]
    pub misuse_shapes: Vec<MisuseSpec>,
    /// The causal factor codes of each control. Additive both ways, like the
    /// sections above: a cache without it gives no finding any factors, and
    /// the publisher omits the key when it has nothing to publish.
    #[serde(default)]
    pub control_factors: Vec<ControlFactors>,
}

/// The causal factors one control addresses: the codes (`CF-0007`) a finding
/// of `control` carries. The publisher writes one entry per control, sorted,
/// with only the factors the control prevents, mitigates or detects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlFactors {
    /// The control code (`RC-019`), the merge key.
    pub control: String,
    #[serde(default)]
    pub factors: Vec<String>,
}

/// A misuse-shape spec: what an error-handling or async shape MEANS, for the
/// misuse lane.
///
/// A retriever reports the shape and the identity it was seen on: the caught
/// type for an overbroad catch (`Exception`), the callee for a discarded
/// error (`os.Remove`) or a blocking call in an async function
/// (`requests.get`). Only this spec says which control the shape violates.
/// A shape whose class no spec names is not judged.
///
/// `role` is how the legitimate-suppression allowlist is written:
///   - `"violates"`: the shape on this identity is a finding under `control`.
///   - `"allowed"`: the shape on this identity is legitimate and is never a
///     finding (a discarded `Close` on a read-only file).
///
/// `type` is an exact identity, or `"*"` for every identity of the class. An
/// exact entry beats a `"*"` entry, so one class-wide `violates` entry and a
/// list of `allowed` identities is the usual form. A role this consumer does
/// not know matches nothing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MisuseSpec {
    /// `overbroad_catch` | `discarded_error` | `sync_over_async` |
    /// `blocking_in_async` | `fire_and_forget` | `missing_await` |
    /// `retry_shape` | `loop_variable_query` | `sql_concat_in_call` |
    /// `print_logging` | `latency_scalar_metric`.
    pub class: String,
    /// The identity the retriever stamped, or `"*"`.
    #[serde(rename = "type")]
    pub type_name: String,
    /// The control a `violates` entry maps the shape to. Empty on `allowed`.
    #[serde(default)]
    pub control: String,
    /// `violates` | `allowed`.
    #[serde(default)]
    pub role: String,
    /// `low` | `medium`. Empty, or any other value, keeps the default of the
    /// class.
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub rationale: String,
}

/// What repo-level config imposes on served requests, if anything.
#[derive(Debug, Clone, PartialEq)]
pub enum ServedBound {
    /// Every applicable spec agrees.
    Agreed(Bounds),
    /// Every applicable spec agrees, and a construction sets the bound in a
    /// function its config names rather than in a field: the text says where
    /// (`its fetch function at src/client.ts:5`), for the finding's reason.
    AgreedVia(Bounds, String),
    /// Specs disagree. Not resolved by picking a winner: taking the strongest
    /// is optimistic, and for a safety property optimism is the one bias you
    /// cannot afford. The affected sites abstain and a human decides.
    Conflict(Vec<String>),
    None,
}

#[derive(Debug, Default)]
pub struct SpecCache {
    apis: HashMap<(String, String), ApiSpec>,
    configs: HashMap<String, ConfigSpec>,
    scopes: HashMap<String, ScopeSpec>,
    config_keys: HashMap<(String, String), ConfigKeySpec>,
    server: Vec<ServerSpec>,
    emissions: Vec<EmissionSpec>,
    construction_bounds: Vec<ConstructionBoundSpec>,
    decorators: Vec<DecoratorSpec>,
    misuse_shapes: Vec<MisuseSpec>,
    control_factors: HashMap<String, Vec<String>>,
    frames: Vec<Frame>,
    frames_rejected: usize,
}

impl SpecCache {
    pub fn load(text: &str) -> anyhow::Result<Self> {
        let f: SpecFile = serde_json::from_str(text)?;
        let mut c = Self::from_file(f);
        (c.frames, c.frames_rejected) = frames::parse(text);
        Ok(c)
    }

    /// The decision frames the cache serves, in publication order.
    pub fn frames(&self) -> &[Frame] {
        &self.frames
    }

    /// Frames the cache carried that did not parse.
    pub fn frames_rejected(&self) -> usize {
        self.frames_rejected
    }

    pub fn from_file(f: SpecFile) -> Self {
        let mut c = SpecCache::default();
        for a in f.apis {
            c.apis.insert((a.type_name.clone(), a.method.clone()), a);
        }
        for s in f.configs {
            c.configs.insert(s.type_name.clone(), s);
        }
        for s in f.scopes {
            c.scopes.insert(s.scope.clone(), s);
        }
        for s in f.config_keys {
            c.config_keys.insert((s.format.clone(), s.key.clone()), s);
        }
        c.server = f.server;
        c.emissions = f.emissions;
        c.construction_bounds = f.construction_bounds;
        for d in f.decorators {
            c.merge_decorator(d);
        }
        for m in f.misuse_shapes {
            c.merge_misuse(m);
        }
        for cf in f.control_factors {
            c.control_factors.insert(cf.control, cf.factors);
        }
        c
    }

    /// The causal factor codes of `control`, empty when the cache names none
    /// (an older cache, or a control with no published factor).
    pub fn control_factors(&self, control: &str) -> &[String] {
        self.control_factors
            .get(control)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    /// Insert a misuse-shape spec, keeping the higher-confidence entry per
    /// (class, type). The role is part of the value, not of the key: an
    /// overlay that is more confident an identity is `allowed` replaces a
    /// baseline `violates` entry for it.
    fn merge_misuse(&mut self, v: MisuseSpec) {
        match self
            .misuse_shapes
            .iter_mut()
            .find(|m| m.class == v.class && m.type_name == v.type_name)
        {
            Some(existing) if existing.confidence >= v.confidence => {}
            Some(existing) => *existing = v,
            None => self.misuse_shapes.push(v),
        }
    }

    /// The misuse-shape specs, for the misuse lane. A slice for the same
    /// reason as [`SpecCache::emission_specs`].
    pub fn misuse_specs(&self) -> &[MisuseSpec] {
        &self.misuse_shapes
    }

    /// Insert a decorator spec, keeping the higher-confidence entry per
    /// identity -- the same policy as apis.
    fn merge_decorator(&mut self, v: DecoratorSpec) {
        match self
            .decorators
            .iter_mut()
            .find(|d| d.identity == v.identity)
        {
            Some(existing) if existing.confidence >= v.confidence => {}
            Some(existing) => *existing = v,
            None => self.decorators.push(v),
        }
    }

    /// Whether `value`, given to a bounding argument of the decorator whose
    /// written callable is `callable` (`shared_task`, `app.task`), is a value
    /// some usable decorator spec declares as NO bound. Every spec governing
    /// the name is consulted, so the answer is the union of their sentinels:
    /// see [`DecoratorSpec`] for why a loose match is the safe one. A
    /// decorator no spec governs declares nothing.
    pub fn decorator_is_unbounded_sentinel(&self, callable: &str, value: &str) -> bool {
        let name = callable.trim().rsplit('.').next().unwrap_or_default();
        let v = value.trim();
        self.decorators
            .iter()
            .filter(|d| d.confidence >= MIN_CONFIDENCE && d.names.iter().any(|n| n == name))
            .flat_map(|d| d.unbounded_sentinels.iter())
            .any(|s| s.trim().eq_ignore_ascii_case(v))
    }

    /// The usable G2 server-entry specs: everything at or above the
    /// confidence floor. A shaky server spec is ignored entirely — it applies
    /// to every registration in the repo at once, the same multiplier that
    /// set [`MIN_CONFIDENCE`].
    pub fn server_specs(&self) -> impl Iterator<Item = &ServerSpec> {
        self.server
            .iter()
            .filter(|s| s.confidence >= MIN_CONFIDENCE)
    }

    /// True when the control does not govern this scope.
    pub fn scope_exempt(&self, scope: &str) -> Option<&ScopeSpec> {
        self.scopes
            .get(scope)
            .filter(|s| !s.applies && s.confidence >= MIN_CONFIDENCE)
    }

    pub fn api(&self, key: &(String, String)) -> Option<&ApiSpec> {
        self.apis.get(key)
    }
    /// The API spec that governs a site. The framework type is tried first:
    /// the server keys ONE spec on it for every concrete type of the
    /// framework (`django.db.models.Manager.get` for each model's
    /// `objects.get`), and a lookup by client type alone matches none of
    /// them. The client type is the fallback, and the only key of a site
    /// that carries no framework type.
    pub fn api_for(&self, site: &Site) -> Option<&ApiSpec> {
        site.spec_types()
            .find_map(|t| self.api(&(t.to_string(), site.method.clone())))
    }
    pub fn config(&self, type_name: &str) -> Option<&ConfigSpec> {
        self.configs.get(type_name)
    }
    /// The config spec of a site's own type, and the type name it is keyed
    /// on. The client type goes FIRST here, the reverse of
    /// [`SpecCache::api_for`]: a config keyed on the concrete type is the
    /// more specific statement, and a bound the repository declared for that
    /// type must not be shadowed by a config for the whole framework.
    pub fn config_for<'a>(&'a self, site: &'a Site) -> Option<(&'a ConfigSpec, &'a str)> {
        let mut types: Vec<&str> = site.spec_types().collect();
        types.reverse();
        types
            .into_iter()
            .find_map(|t| self.config(t).map(|c| (c, t)))
    }
    /// [`SpecCache::call_family`] for a site: the first of its spec types
    /// that names a family. The framework type goes first because a concrete
    /// type's name is the application's (`app.models.CacheEntry.objects`),
    /// and the keyword classifier would read it as another family.
    pub fn call_family_for(&self, api: &ApiSpec, site: &Site) -> Option<Family> {
        site.spec_types().find_map(|t| self.call_family(api, t))
    }
    /// The I/O family of a call, which names the one repo-level client bound
    /// that may broaden to it. The authored tag on the call's own API spec
    /// wins; then the tag on its client type's config spec, at or above the
    /// confidence floor; then the keyword classifier on the type name. `None`
    /// — no tag and no recognised keyword — is never broadened.
    pub fn call_family(&self, api: &ApiSpec, client_type: &str) -> Option<Family> {
        api.family
            .or_else(|| {
                self.config(client_type)
                    .filter(|c| c.confidence >= MIN_CONFIDENCE)
                    .and_then(|c| c.family)
            })
            .or_else(|| client_family(client_type))
    }
    /// The G6 config-lane lookup: the spec for one (format, key) identity.
    pub fn config_key(&self, format: &str, key: &str) -> Option<&ConfigKeySpec> {
        self.config_keys.get(&(format.to_string(), key.to_string()))
    }
    /// The G4 emission specs, for the emission lane's evaluator. A slice, not
    /// a keyed lookup: the lane's matches are (type, category, control, role)
    /// combinations and the corpus is small (tens of entries).
    pub fn emission_specs(&self) -> &[EmissionSpec] {
        &self.emissions
    }
    /// The construction-bound specs, for the unsized-construction lane. A
    /// slice for the same reason as [`SpecCache::emission_specs`].
    pub fn construction_bound_specs(&self) -> &[ConstructionBoundSpec] {
        &self.construction_bounds
    }
    /// The apis section alone. `len()` sums every section, so a
    /// vocabulary-only artifact (scopes, config keys, emissions, no apis)
    /// reads as populated by it; the G1 call-site lane abstains on every
    /// surface when THIS is zero.
    pub fn api_count(&self) -> usize {
        self.apis.len()
    }
    /// The configs section alone (the construction-lane counterpart).
    pub fn config_count(&self) -> usize {
        self.configs.len()
    }
    pub fn len(&self) -> usize {
        self.apis.len()
            + self.configs.len()
            + self.scopes.len()
            + self.config_keys.len()
            + self.server.len()
            + self.emissions.len()
            + self.construction_bounds.len()
            + self.decorators.len()
            + self.misuse_shapes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Merge another cache in, preferring the higher-confidence spec. This is
    /// what lets a shipped baseline cache be extended by locally-inferred specs
    /// without a human resolving every overlap.
    pub fn merge(&mut self, other: SpecCache) {
        for (k, v) in other.apis {
            match self.apis.get(&k) {
                Some(existing) if existing.confidence >= v.confidence => {}
                _ => {
                    self.apis.insert(k, v);
                }
            }
        }
        // A declared (.revelara.yaml) config is a policy decision about the
        // type as deployed, not a competing estimate: it wins the merge
        // outright, whatever the served spec's confidence, and a served spec
        // never displaces it. Under the plain confidence rule the shipped
        // `net/http.Client` spec at confidence 1 silently dropped an equal-
        // confidence declaration, so the operator's claim never reached the
        // propagator.
        for (k, v) in other.configs {
            match self.configs.get(&k) {
                Some(existing) if existing.declared => {}
                Some(existing) if existing.confidence >= v.confidence && !v.declared => {}
                _ => {
                    self.configs.insert(k, v);
                }
            }
        }
        for (k, v) in other.config_keys {
            match self.config_keys.get(&k) {
                Some(existing) if existing.confidence >= v.confidence => {}
                _ => {
                    self.config_keys.insert(k, v);
                }
            }
        }
        for v in other.server {
            match self
                .server
                .iter_mut()
                .find(|s| s.control == v.control && s.kind == v.kind)
            {
                Some(existing) if existing.confidence >= v.confidence => {}
                Some(existing) => *existing = v,
                None => self.server.push(v),
            }
        }
        // Emission specs merge on (type, category, control), preferring the
        // higher-confidence entry — same policy as apis/configs.
        for v in other.emissions {
            match self.emissions.iter_mut().find(|e| {
                e.type_name == v.type_name && e.category == v.category && e.control == v.control
            }) {
                Some(existing) if existing.confidence >= v.confidence => {}
                Some(existing) => *existing = v,
                None => self.emissions.push(v),
            }
        }
        // Construction-bound specs merge on (type, class, control), same
        // policy as emissions.
        for v in other.construction_bounds {
            match self.construction_bounds.iter_mut().find(|e| {
                e.type_name == v.type_name && e.class == v.class && e.control == v.control
            }) {
                Some(existing) if existing.confidence >= v.confidence => {}
                Some(existing) => *existing = v,
                None => self.construction_bounds.push(v),
            }
        }
        for v in other.decorators {
            self.merge_decorator(v);
        }
        for v in other.misuse_shapes {
            self.merge_misuse(v);
        }
        // No confidence to compare: the overlay's entry for a control
        // replaces the baseline's.
        self.control_factors.extend(other.control_factors);
        // An overlay frame replaces the baseline's for its control and frame
        // id; a control's named frame sits beside its main frame.
        for f in other.frames {
            match self.frames.iter_mut().find(|e| e.same_frame(&f)) {
                Some(existing) => *existing = f,
                None => self.frames.push(f),
            }
        }
        self.frames_rejected += other.frames_rejected;
    }

    /// What the repo's own construction sites impose on served requests.
    pub fn served_bound(&self, cfg: &RepoConfig) -> ServedBound {
        let mut seen: Vec<(String, Bounds)> = Vec::new();
        for c in &cfg.constructions {
            let Some(spec) = self.config(&c.type_name) else {
                continue;
            };
            if spec.scope != Scope::ServedRequests || spec.confidence < MIN_CONFIDENCE {
                continue;
            }
            if matches!(spec.bounds, Bounds::WholeCall | Bounds::PhaseOnly)
                && !seen.iter().any(|(t, _)| t == &c.type_name)
            {
                seen.push((c.type_name.clone(), spec.bounds));
            }
        }
        match seen.len() {
            0 => ServedBound::None,
            _ => {
                let first = seen[0].1;
                if seen.iter().all(|(_, b)| *b == first) {
                    ServedBound::Agreed(first)
                } else {
                    ServedBound::Conflict(seen.iter().map(|(t, b)| format!("{t}={b:?}")).collect())
                }
            }
        }
    }

    /// What the repo's construction sites impose on calls made THROUGH their
    /// own clients (`this_client` scope) — the analog of `served_bound` for
    /// client config. A DB pool constructed with a whole-call `query_timeout`
    /// bounds every query issued on it, but for a DI-injected pool that
    /// construction is nowhere near the call site, so per-site retrieval can
    /// never see it. This is the repo-level fact that closes the gap.
    ///
    /// Deliberately conservative (soundness pin): `Agreed` only
    /// when every `this_client` whole/phase config in the repo agrees. If they
    /// conflict, this returns `Conflict` and the caller abstains rather than
    /// guessing which config governs a call — a false pass on a reliability
    /// property is the one error we refuse. `Agreed` is what licenses the
    /// guarded broadening to related DB-family calls; exact-type matches do not
    /// need it.
    /// Group the repo's `this_client` config constructions BY I/O family and
    /// resolve each family's bound independently. A DB pool's whole-call
    /// timeout governs the Database family; an image tool's timeout governs no
    /// recognised family and is dropped. A call is later broadened only by its
    /// OWN family's bound, so one client's timeout can never mask another's
    /// unbounded calls. Within a family: `Agreed` iff every construction agrees,
    /// else `Conflict` (abstain). Constructions whose type has no family are
    /// skipped — never a basis for broadening.
    ///
    /// A construction whose config names a function that times out every
    /// request (`timeout_via`) corroborates its type's spec whatever fields
    /// the spec names: the bound is set, under a name the spec cannot list.
    /// The family's bound then says where ([`ServedBound::AgreedVia`]).
    pub fn client_bound_by_family(&self, cfg: &RepoConfig) -> HashMap<Family, ServedBound> {
        let mut by_family: HashMap<Family, Vec<(String, Bounds)>> = HashMap::new();
        let mut via_by_family: HashMap<Family, Vec<String>> = HashMap::new();
        for c in &cfg.constructions {
            let Some(spec) = self.config(&c.type_name) else {
                continue;
            };
            if spec.scope != Scope::ThisClient || spec.confidence < MIN_CONFIDENCE {
                continue;
            }
            if !matches!(spec.bounds, Bounds::WholeCall | Bounds::PhaseOnly) {
                continue;
            }
            // A whole-call spec that names no bounding field cannot be
            // corroborated by any construction, so it is no basis for
            // broadening either; one that names fields is corroborated only
            // by a construction that sets one of them. A literal
            // that set only `Transport` is not a whole-call timeout, and
            // neither is one that set `Timeout: 0`: a zero duration is the
            // field's "no timeout", so it counts as unset. A function that
            // times out every request is a bound set, whatever the fields.
            if c.timeout_via.is_empty()
                && (spec.names_no_bounding_field()
                    || (!spec.fields.is_empty()
                        && !c
                            .fields
                            .iter()
                            .any(|f| spec.fields.contains(f) && !c.zero_fields.contains(f))))
            {
                continue;
            }
            let Some(fam) = spec.family_or_classified() else {
                continue;
            };
            let seen = by_family.entry(fam).or_default();
            if !seen.iter().any(|(t, _)| t == &c.type_name) {
                seen.push((c.type_name.clone(), spec.bounds));
            }
            let via = via_by_family.entry(fam).or_default();
            for v in &c.timeout_via {
                let at = format!("its {} function at {}:{}", v.symbol, v.file, v.line);
                if !via.contains(&at) {
                    via.push(at);
                }
            }
        }
        by_family
            .into_iter()
            .map(|(fam, seen)| {
                let first = seen[0].1;
                let via = via_by_family.remove(&fam).unwrap_or_default();
                let bound = if seen.iter().any(|(_, b)| *b != first) {
                    ServedBound::Conflict(seen.iter().map(|(t, b)| format!("{t}={b:?}")).collect())
                } else if via.is_empty() {
                    ServedBound::Agreed(first)
                } else {
                    ServedBound::AgreedVia(first, via.join(", "))
                };
                (fam, bound)
            })
            .collect()
    }
}

/// The verdict a spec forces on its own, before any evidence is searched.
/// Returns `None` when the site still has to be decided from evidence.
pub fn spec_gate(spec: Option<&ApiSpec>) -> Option<(Verdict, String)> {
    let Some(s) = spec else {
        return Some((Verdict::Abstain, "no spec for this API".into()));
    };
    match s.blocking {
        Blocking::No => Some((
            Verdict::NotApplicable,
            format!("spec: {} does not block", s.method),
        )),
        Blocking::Unknown => Some((Verdict::Abstain, "spec: API unrecognised".into())),
        Blocking::Depends => Some((
            Verdict::Abstain,
            "spec: blocking depends on the call; needs per-site judgement".into(),
        )),
        Blocking::Yes if s.confidence < MIN_CONFIDENCE => Some((
            Verdict::Abstain,
            format!("spec confidence {:.2} below {MIN_CONFIDENCE}", s.confidence),
        )),
        // The call blocks, and blocking is the POINT of it.
        // Resolved as NotApplicable for the same reason `Blocking::No` is:
        // there is no bound to look for, so searching for one and then
        // reporting its absence describes nothing the reader can act on.
        // `uvicorn.run` returns when the process is killed; a deadline on it
        // is not a fix, it is a shorter outage.
        //
        // Placed AFTER the confidence floor deliberately: a spec too shaky to
        // decide that the call blocks is too shaky to decide why it blocks,
        // and abstaining routes it to an author instead of silently removing
        // it from the report.
        Blocking::Yes => s.blocking_intent.by_design_role().map(|role| {
            (
                Verdict::NotApplicable,
                format!(
                    "{BY_DESIGN_PREFIX}{}.{} ({}){BY_DESIGN_SEP}waiting is the contract here, \
                     so no deadline is expected",
                    s.type_name,
                    s.method,
                    role.label(),
                ),
            )
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvl_core::{ConfigFact, Site, Snippet};

    fn api(blocking: Blocking, confidence: f64) -> ApiSpec {
        ApiSpec {
            type_name: "t".into(),
            method: "Do".into(),
            blocking,
            bounded_by: vec![Mechanism::Context],
            confidence,
            rationale: String::new(),
            site_count: 1,
            site_kinds: vec![],
            unbounded_sentinels: vec![],
            default_bound: DefaultBound::Unknown,
            default_bounds: vec![],
            blocking_intent: BlockingIntent::Incidental,
            family: None,
            capacity_arg: None,
        }
    }

    #[test]
    fn sections_name_every_spec_file_key() {
        let v = serde_json::to_value(SpecFile::default()).unwrap();
        for key in v.as_object().unwrap().keys() {
            assert!(
                SECTIONS.contains(&key.as_str()),
                "{key} missing from SECTIONS"
            );
        }
        assert!(SECTIONS.contains(&"frames"));
    }

    #[test]
    fn depends_routes_to_judgement_rather_than_asserting() {
        let (v, why) = spec_gate(Some(&api(Blocking::Depends, 0.9))).unwrap();
        assert_eq!(v, Verdict::Abstain);
        assert!(why.contains("depends"));
    }

    #[test]
    fn low_confidence_blocking_spec_abstains() {
        let (v, _) = spec_gate(Some(&api(Blocking::Yes, 0.55))).unwrap();
        assert_eq!(
            v,
            Verdict::Abstain,
            "a shaky spec applies to every site at once"
        );
        assert!(spec_gate(Some(&api(Blocking::Yes, 0.9))).is_none());
    }

    #[test]
    fn non_blocking_is_not_applicable_not_satisfies() {
        let (v, _) = spec_gate(Some(&api(Blocking::No, 0.9))).unwrap();
        assert_eq!(v, Verdict::NotApplicable);
    }

    #[test]
    fn missing_spec_abstains() {
        assert_eq!(spec_gate(None).unwrap().0, Verdict::Abstain);
    }

    fn cache(specs: Vec<(&str, Bounds, Scope, f64)>) -> SpecCache {
        SpecCache::from_file(SpecFile {
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            apis: vec![],
            configs: specs
                .into_iter()
                .map(|(t, b, s, c)| ConfigSpec {
                    type_name: t.into(),
                    bounds: b,
                    scope: s,
                    confidence: c,
                    rationale: String::new(),
                    fields: vec![],
                    default_bound: DefaultBound::Unknown,
                    unbounded_sentinels: vec![],
                    declared: false,
                    family: None,
                })
                .collect(),
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn repo(types: &[&str]) -> RepoConfig {
        RepoConfig {
            snapshot_id: "r".into(),
            constructions: types
                .iter()
                .map(|t| ConfigFact {
                    type_name: (*t).into(),
                    fields: vec!["Timeout".into()],
                    ..Default::default()
                })
                .collect(),
            construction_sites: Vec::new(),
            test_files_skipped: 0,
            test_files_skipped_paths: Vec::new(),
            parse_incomplete_paths: Vec::new(),
            retrieval: Vec::new(),
            dependency_trees_uninstalled: 0,
            dependency_trees_uninstalled_paths: Vec::new(),
            tu_includes: Vec::new(),
        }
    }

    #[test]
    fn conflicting_server_specs_are_not_resolved_by_taking_the_strongest() {
        let c = cache(vec![
            (
                "cfg.ServerConfig",
                Bounds::WholeCall,
                Scope::ServedRequests,
                0.9,
            ),
            (
                "net/http.Server",
                Bounds::PhaseOnly,
                Scope::ServedRequests,
                0.9,
            ),
        ]);
        match c.served_bound(&repo(&["cfg.ServerConfig", "net/http.Server"])) {
            ServedBound::Conflict(v) => assert_eq!(v.len(), 2),
            other => panic!("expected Conflict, got {other:?}"),
        }
    }

    #[test]
    fn agreeing_server_specs_are_used() {
        let c = cache(vec![(
            "net/http.Server",
            Bounds::PhaseOnly,
            Scope::ServedRequests,
            0.9,
        )]);
        assert_eq!(
            c.served_bound(&repo(&["net/http.Server"])),
            ServedBound::Agreed(Bounds::PhaseOnly)
        );
    }

    // --- config specs name their bounding fields ---

    #[test]
    fn config_spec_fields_default_to_empty_and_round_trip_when_set() {
        let legacy: ConfigSpec = serde_json::from_str(
            r#"{"type":"net/http.Client","bounds":"whole_call","scope":"this_client","confidence":1}"#,
        )
        .unwrap();
        assert!(legacy.fields.is_empty());
        assert_eq!(legacy.default_bound, DefaultBound::Unknown);
        // A legacy spec re-serializes without the key: byte for byte what it was.
        assert!(!serde_json::to_string(&legacy).unwrap().contains("fields"));
        let named: ConfigSpec = serde_json::from_str(
            r#"{"type":"net/http.Client","bounds":"whole_call","scope":"this_client","confidence":1,"fields":["Timeout"],"default_bound":{"kind":"none"}}"#,
        )
        .unwrap();
        assert_eq!(named.fields, vec!["Timeout".to_string()]);
        assert_eq!(named.default_bound, DefaultBound::None);
        assert!(serde_json::to_string(&named)
            .unwrap()
            .contains(r#""fields":["Timeout"]"#));
        let by_default: ConfigSpec = serde_json::from_str(
            r#"{"type":"System.Net.Http.HttpClient","bounds":"whole_call","scope":"this_client","confidence":0.9,"default_bound":{"kind":"seconds","seconds":100}}"#,
        )
        .unwrap();
        assert_eq!(
            by_default.default_bound,
            DefaultBound::Seconds {
                seconds: 100.0,
                attempts: 1,
            }
        );
    }

    fn cfg(bounds: Bounds, scope: Scope, fields: &[&str], declared: bool) -> ConfigSpec {
        ConfigSpec {
            type_name: "net/http.Client".into(),
            bounds,
            scope,
            confidence: 1.0,
            rationale: String::new(),
            fields: fields.iter().map(|f| f.to_string()).collect(),
            default_bound: DefaultBound::Unknown,
            unbounded_sentinels: vec![],
            declared,
            family: None,
        }
    }

    fn cache_of(configs: Vec<ConfigSpec>) -> SpecCache {
        SpecCache::from_file(SpecFile {
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            apis: vec![],
            configs,
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        })
    }

    fn repo_with(constructions: &[(&str, &[&str])]) -> RepoConfig {
        RepoConfig {
            snapshot_id: "r".into(),
            constructions: constructions
                .iter()
                .map(|(t, fields)| ConfigFact {
                    type_name: (*t).into(),
                    fields: fields.iter().map(|f| f.to_string()).collect(),
                    ..Default::default()
                })
                .collect(),
            construction_sites: Vec::new(),
            test_files_skipped: 0,
            test_files_skipped_paths: Vec::new(),
            parse_incomplete_paths: Vec::new(),
            retrieval: Vec::new(),
            dependency_trees_uninstalled: 0,
            dependency_trees_uninstalled_paths: Vec::new(),
            tu_includes: Vec::new(),
        }
    }

    #[test]
    fn names_no_bounding_field_is_exactly_the_bare_whole_call_this_client_shape() {
        assert!(cfg(Bounds::WholeCall, Scope::ThisClient, &[], false).names_no_bounding_field());
        assert!(
            !cfg(Bounds::WholeCall, Scope::ThisClient, &["Timeout"], false)
                .names_no_bounding_field()
        );
        assert!(
            !cfg(Bounds::WholeCall, Scope::ThisClient, &[], true).names_no_bounding_field(),
            "a declared bound is an operator claim, not a field claim"
        );
        assert!(
            !cfg(Bounds::PhaseOnly, Scope::ThisClient, &[], false).names_no_bounding_field(),
            "phase-only never satisfies, so there is nothing to guard"
        );
        assert!(
            !cfg(Bounds::WholeCall, Scope::ServedRequests, &[], false).names_no_bounding_field()
        );
        // A library default IS a named bound: constructing the type is the
        // evidence (System.Net.Http.HttpClient's 100s).
        let mut by_default = cfg(Bounds::WholeCall, Scope::ThisClient, &[], false);
        by_default.default_bound = DefaultBound::Seconds {
            seconds: 100.0,
            attempts: 1,
        };
        assert!(!by_default.names_no_bounding_field());
        // "Applies no default" without a field is still nothing to check.
        let mut no_default = cfg(Bounds::WholeCall, Scope::ThisClient, &[], false);
        no_default.default_bound = DefaultBound::None;
        assert!(no_default.names_no_bounding_field());
    }

    #[test]
    fn an_authored_family_parses_and_a_legacy_spec_round_trips_without_it() {
        let legacy: ConfigSpec = serde_json::from_str(
            r#"{"type":"typeorm.Repository","bounds":"whole_call","scope":"this_client","confidence":1}"#,
        )
        .unwrap();
        assert_eq!(legacy.family, None);
        assert!(!serde_json::to_string(&legacy).unwrap().contains("family"));
        for (tag, fam) in [
            ("database", Family::Database),
            ("http", Family::Http),
            ("cache", Family::Cache),
            ("rpc", Family::Rpc),
            ("queue", Family::MessageQueue),
        ] {
            let c: ConfigSpec = serde_json::from_str(&format!(
                r#"{{"type":"x.Repository","bounds":"whole_call","scope":"this_client","confidence":1,"family":"{tag}"}}"#
            ))
            .unwrap();
            assert_eq!(c.family, Some(fam), "{tag}");
            // What is written back is what the authorer wrote.
            assert!(serde_json::to_string(&c)
                .unwrap()
                .contains(&format!(r#""family":"{tag}""#)));
            let a: ApiSpec = serde_json::from_str(&format!(
                r#"{{"type":"x.Repository","method":"find","blocking":"yes","family":"{tag}"}}"#
            ))
            .unwrap();
            assert_eq!(a.family, Some(fam), "{tag}");
        }
    }

    #[test]
    fn an_unreadable_family_degrades_to_the_keyword_fallback_and_never_fails_the_load() {
        // A newer corpus, a null, a wrong type, a near-miss spelling: each is
        // "no tag", and the rest of the artifact still loads.
        for bad in [
            r#""storage""#,
            "null",
            "7",
            r#"["database"]"#,
            r#""Database""#,
        ] {
            let text = format!(
                r#"{{"apis":[{{"type":"x.Repository","method":"find","blocking":"yes","family":{bad}}}],
                    "configs":[{{"type":"x.Repository","bounds":"whole_call","scope":"this_client","confidence":1,"family":{bad}}}]}}"#
            );
            let c = SpecCache::load(&text).unwrap_or_else(|e| panic!("{bad}: {e}"));
            assert_eq!(c.config("x.Repository").unwrap().family, None, "{bad}");
            let key = ("x.Repository".to_string(), "find".to_string());
            assert_eq!(c.api(&key).unwrap().family, None, "{bad}");
        }
    }

    /// A whole-call `this_client` config spec naming `Timeout`, for a type
    /// the keyword classifier does not recognise unless told.
    fn tagged(type_name: &str, family: Option<Family>, confidence: f64) -> ConfigSpec {
        ConfigSpec {
            type_name: type_name.into(),
            confidence,
            family,
            ..cfg(Bounds::WholeCall, Scope::ThisClient, &["Timeout"], false)
        }
    }

    #[test]
    fn an_authored_family_recovers_broadening_for_a_type_the_keywords_miss() {
        // A bare `Repository` carries no keyword, so untagged it is no basis
        // for broadening; tagged `database` it bounds the Database family.
        let repo = repo_with(&[("orm.Repository", &["Timeout"])]);
        assert_eq!(client_family("orm.Repository"), None);
        assert!(cache_of(vec![tagged("orm.Repository", None, 1.0)])
            .client_bound_by_family(&repo)
            .is_empty());
        assert_eq!(
            cache_of(vec![tagged("orm.Repository", Some(Family::Database), 1.0)])
                .client_bound_by_family(&repo)
                .get(&Family::Database),
            Some(&ServedBound::Agreed(Bounds::WholeCall))
        );
    }

    #[test]
    fn an_authored_family_overrides_the_keyword_classifier() {
        // `httpcache.Store` reads as Http by keyword; the authorer says cache.
        // The bound lands in Cache and NOT in Http, so the tag cannot widen a
        // bound into two families at once.
        let got = cache_of(vec![tagged("httpcache.Store", Some(Family::Cache), 1.0)])
            .client_bound_by_family(&repo_with(&[("httpcache.Store", &["Timeout"])]));
        assert_eq!(
            got.get(&Family::Cache),
            Some(&ServedBound::Agreed(Bounds::WholeCall))
        );
        assert_eq!(got.get(&Family::Http), None);
    }

    #[test]
    fn api_for_tries_the_framework_type_then_the_client_type() {
        let spec_of = |t: &str, confidence| ApiSpec {
            type_name: t.into(),
            method: "get".into(),
            ..api(Blocking::Yes, confidence)
        };
        let site = Site {
            client_type: "app.models.X.objects".into(),
            framework_type: "django.db.models.Manager".into(),
            method: "get".into(),
            ..Default::default()
        };
        let cache = |apis| {
            SpecCache::from_file(SpecFile {
                apis,
                configs: vec![],
                scopes: vec![],
                config_keys: vec![],
                server: vec![],
                emissions: vec![],
                construction_bounds: vec![],
                decorators: vec![],
                misuse_shapes: vec![],
                control_factors: vec![],
            })
        };
        // Both keyed: the framework spec wins.
        let both = cache(vec![
            spec_of("app.models.X.objects", 0.7),
            spec_of("django.db.models.Manager", 0.9),
        ]);
        assert_eq!(
            both.api_for(&site).unwrap().type_name,
            "django.db.models.Manager"
        );
        // Only the concrete type keyed: the fallback.
        let concrete = cache(vec![spec_of("app.models.X.objects", 0.7)]);
        assert_eq!(
            concrete.api_for(&site).unwrap().type_name,
            "app.models.X.objects"
        );
        // A site with no framework type never matches a framework spec.
        let plain = Site {
            framework_type: String::new(),
            ..site.clone()
        };
        let framework = cache(vec![spec_of("django.db.models.Manager", 0.9)]);
        assert!(framework.api_for(&plain).is_none());
        assert!(framework.api_for(&site).is_some());
        // Another method of the framework type is another spec.
        let other = Site {
            method: "filter".into(),
            ..site
        };
        assert!(framework.api_for(&other).is_none());
    }

    #[test]
    fn config_for_tries_the_client_type_then_the_framework_type() {
        let site = Site {
            client_type: "app.models.X.objects".into(),
            framework_type: "orm.Repository".into(),
            ..Default::default()
        };
        let framework = tagged("orm.Repository", None, 0.9);
        let concrete = tagged("app.models.X.objects", None, 0.9);
        let only_framework = cache_of(vec![framework.clone()]);
        assert_eq!(
            only_framework.config_for(&site).map(|(_, t)| t),
            Some("orm.Repository")
        );
        let both = cache_of(vec![framework, concrete]);
        assert_eq!(
            both.config_for(&site).map(|(_, t)| t),
            Some("app.models.X.objects")
        );
        assert!(cache_of(vec![]).config_for(&site).is_none());
    }

    #[test]
    fn call_family_for_reads_the_framework_type_before_the_client_type() {
        // `app.models.CacheEntry.objects` holds the keyword of another
        // family. The framework type says what the receiver is.
        let site = Site {
            client_type: "app.models.CacheEntry.objects".into(),
            framework_type: "orm.Repository".into(),
            method: "get".into(),
            ..Default::default()
        };
        let spec = api(Blocking::Yes, 0.9);
        let with_cfg = cache_of(vec![tagged("orm.Repository", Some(Family::Database), 0.9)]);
        assert_eq!(
            with_cfg.call_family_for(&spec, &site),
            Some(Family::Database)
        );
        // No framework type: exactly call_family on the client type.
        let plain = Site {
            framework_type: String::new(),
            ..site
        };
        assert_eq!(
            with_cfg.call_family_for(&spec, &plain),
            with_cfg.call_family(&spec, &plain.client_type)
        );
    }

    #[test]
    fn call_family_prefers_the_api_tag_then_the_config_tag_then_keywords() {
        let api_of = |family| ApiSpec {
            type_name: "orm.Repository".into(),
            family,
            ..api(Blocking::Yes, 0.9)
        };
        let none = cache_of(vec![]);
        // Nothing authored, no keyword: no family, so never broadened.
        assert_eq!(none.call_family(&api_of(None), "orm.Repository"), None);
        // Nothing authored: the keyword classifier, exactly as before.
        assert_eq!(
            none.call_family(&api_of(None), "typeorm.QueryRunner"),
            Some(Family::Database)
        );
        // The API's own tag wins over the keywords.
        assert_eq!(
            none.call_family(&api_of(Some(Family::Cache)), "typeorm.QueryRunner"),
            Some(Family::Cache)
        );
        // No API tag: the client type's config spec says what the type is.
        let with_cfg = cache_of(vec![tagged("orm.Repository", Some(Family::Database), 0.9)]);
        assert_eq!(
            with_cfg.call_family(&api_of(None), "orm.Repository"),
            Some(Family::Database)
        );
        assert_eq!(
            with_cfg.call_family(&api_of(Some(Family::Rpc)), "orm.Repository"),
            Some(Family::Rpc)
        );
        // A config spec below the confidence floor is ignored entirely, tag
        // included: a shaky spec must not license borrowing a bound.
        let shaky = cache_of(vec![tagged("orm.Repository", Some(Family::Database), 0.3)]);
        assert_eq!(shaky.call_family(&api_of(None), "orm.Repository"), None);
    }

    #[test]
    fn family_broadening_needs_a_construction_setting_the_named_field() {
        let c = cache_of(vec![cfg(
            Bounds::WholeCall,
            Scope::ThisClient,
            &["Timeout"],
            false,
        )]);
        // A literal that sets only Transport carries no whole-call timeout.
        assert_eq!(
            c.client_bound_by_family(&repo_with(&[("net/http.Client", &["Transport"])]))
                .get(&Family::Http),
            None
        );
        assert_eq!(
            c.client_bound_by_family(&repo_with(&[("net/http.Client", &["Timeout"])]))
                .get(&Family::Http),
            Some(&ServedBound::Agreed(Bounds::WholeCall))
        );
    }

    #[test]
    fn a_function_that_times_out_every_request_carries_the_family_and_says_where() {
        let via = |fields: &[&str]| {
            let mut r = repo_with(&[("net/http.Client", fields)]);
            r.constructions[0].timeout_via = vec![Snippet {
                file: "src/client.ts".into(),
                line: 5,
                symbol: "fetch".into(),
                source: String::new(),
            }];
            r
        };
        let want = Some(ServedBound::AgreedVia(
            Bounds::WholeCall,
            "its fetch function at src/client.ts:5".into(),
        ));
        // No field the spec names is set, and the bound is there all the same.
        let named = cache_of(vec![cfg(
            Bounds::WholeCall,
            Scope::ThisClient,
            &["Timeout"],
            false,
        )]);
        assert_eq!(
            named
                .client_bound_by_family(&via(&[]))
                .get(&Family::Http)
                .cloned(),
            want
        );
        // A spec that names no field has nothing else to corroborate it.
        let bare = cache_of(vec![cfg(Bounds::WholeCall, Scope::ThisClient, &[], false)]);
        assert_eq!(
            bare.client_bound_by_family(&via(&[]))
                .get(&Family::Http)
                .cloned(),
            want
        );
    }

    #[test]
    fn a_named_field_set_to_zero_is_not_a_basis_for_family_broadening() {
        let c = cache_of(vec![cfg(
            Bounds::WholeCall,
            Scope::ThisClient,
            &["Timeout"],
            false,
        )]);
        let repo_zeroing = |fields: &[&str], zero: &[&str]| {
            let mut r = repo_with(&[("net/http.Client", fields)]);
            r.constructions[0].zero_fields = zero.iter().map(|f| f.to_string()).collect();
            r
        };
        // `http.Client{Timeout: 0}` is Go's "no timeout": the field is named
        // and nothing is bounded, so no sibling may borrow a bound from it.
        assert_eq!(
            c.client_bound_by_family(&repo_zeroing(&["Timeout"], &["Timeout"]))
                .get(&Family::Http),
            None
        );
        // A zero on some other field takes nothing from a real Timeout.
        assert_eq!(
            c.client_bound_by_family(&repo_zeroing(&["Timeout", "MaxRetries"], &["MaxRetries"]))
                .get(&Family::Http),
            Some(&ServedBound::Agreed(Bounds::WholeCall))
        );
        // The zeroed literal neither vouches nor vetoes: a second literal of
        // the same type with a real Timeout still carries the family.
        let mut both = repo_zeroing(&["Timeout"], &["Timeout"]);
        both.constructions
            .extend(repo_with(&[("net/http.Client", &["Timeout"])]).constructions);
        assert_eq!(
            c.client_bound_by_family(&both).get(&Family::Http),
            Some(&ServedBound::Agreed(Bounds::WholeCall))
        );
    }

    #[test]
    fn a_bare_whole_call_spec_is_not_a_basis_for_family_broadening() {
        // The same spec the exact-type path refuses to credit must not
        // broaden its neighbours either: nothing in a construction can
        // corroborate a bound the spec never located.
        let bare = cache_of(vec![cfg(Bounds::WholeCall, Scope::ThisClient, &[], false)]);
        assert_eq!(
            bare.client_bound_by_family(&repo_with(&[("net/http.Client", &["Timeout"])]))
                .get(&Family::Http),
            None
        );
        // The conservative direction is untouched: a bare phase-only spec
        // still reports its phase-only bound, a violation downstream.
        let phase = cache_of(vec![cfg(Bounds::PhaseOnly, Scope::ThisClient, &[], false)]);
        assert_eq!(
            phase
                .client_bound_by_family(&repo_with(&[("net/http.Client", &["DialTimeout"])]))
                .get(&Family::Http),
            Some(&ServedBound::Agreed(Bounds::PhaseOnly))
        );
    }

    #[test]
    fn low_confidence_config_specs_are_ignored_entirely() {
        let c = cache(vec![(
            "net/http.Server",
            Bounds::WholeCall,
            Scope::ServedRequests,
            0.3,
        )]);
        assert_eq!(
            c.served_bound(&repo(&["net/http.Server"])),
            ServedBound::None
        );
    }

    #[test]
    fn merge_keys_frames_by_control_and_frame_id() {
        let frames = |json: &str| SpecCache::load(json).unwrap();
        let mut base = frames(
            r#"{"apis":[],"frames":[
            {"control":"RC-006","version":"v1","habitat":"repository","question":"Main?"}]}"#,
        );
        base.merge(frames(
            r#"{"apis":[],"frames":[
            {"control":"RC-006","frame":"runbook-currency","version":"v1","habitat":"repository","question":"Current?"},
            {"control":"RC-006","version":"v2","habitat":"repository","question":"Main again?"}]}"#,
        ));
        let got: Vec<(&str, &str, &str)> = base
            .frames()
            .iter()
            .map(|f| (f.control.as_str(), f.frame.as_str(), f.version.as_str()))
            .collect();
        assert_eq!(
            got,
            [("RC-006", "", "v2"), ("RC-006", "runbook-currency", "v1")],
            "the overlay's main frame replaces the main frame; the named frame sits beside it"
        );
    }

    #[test]
    fn merge_prefers_higher_confidence() {
        let mut base = SpecCache::from_file(SpecFile {
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            apis: vec![api(Blocking::Yes, 0.7)],
            configs: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        });
        let mut better = api(Blocking::No, 0.95);
        better.rationale = "local".into();
        base.merge(SpecCache::from_file(SpecFile {
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            apis: vec![better],
            configs: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        }));
        let got = base.api(&("t".into(), "Do".into())).unwrap();
        assert_eq!(got.blocking, Blocking::No);
        assert_eq!(got.rationale, "local");
    }
    #[test]
    fn a_declared_config_wins_the_merge_whatever_the_served_confidence() {
        // Under the plain higher-confidence rule the existing entry stays and
        // the declaration is silently dropped, so the operator's claim never
        // reaches the propagator and the site abstains on the bare spec it was
        // declared to close. A declaration is a policy decision about the type
        // as deployed, so it wins the merge outright.
        let mut base = cache_of(vec![cfg(Bounds::WholeCall, Scope::ThisClient, &[], false)]);
        let mut declared = cfg(Bounds::WholeCall, Scope::ThisClient, &[], true);
        declared.rationale = "declared in .revelara.yaml: egress proxy enforces 30s".into();
        base.merge(cache_of(vec![declared]));
        let got = base.config("net/http.Client").unwrap();
        assert!(
            got.declared,
            "the declaration must displace the served spec"
        );
        assert!(got.rationale.contains("declared in .revelara.yaml"));
        // And nothing served later displaces it, however confident.
        let mut served = cfg(Bounds::WholeCall, Scope::ThisClient, &["Timeout"], false);
        served.confidence = 1.0;
        base.merge(cache_of(vec![served]));
        assert!(
            base.config("net/http.Client").unwrap().declared,
            "a served spec must not displace a declaration"
        );
    }

    #[test]
    fn config_key_specs_parse_from_a_spec_file_and_are_looked_up() {
        // The G6 lane's spec kind rides the SAME SpecFile the signed cache
        // carries. `config_keys` is serde-defaulted so every existing cache
        // (which lacks the section) still parses — the envelope schema does
        // not change.
        let text = r#"{
            "apis": [],
            "configs": [],
            "scopes": [],
            "config_keys": [
                {"format": "github-actions", "key": "job.timeout-minutes",
                 "expect": {"kind": "present"},
                 "confidence": 0.9, "control": "RC-013",
                 "rationale": "a job without an explicit timeout runs 6h"}
            ]
        }"#;
        let cache = SpecCache::load(text).unwrap();
        let spec = cache
            .config_key("github-actions", "job.timeout-minutes")
            .expect("the config-key spec is retrievable by (format, key)");
        assert_eq!(spec.control, "RC-013");
        assert!(matches!(spec.expect, ConfigExpect::Present));
        assert!(cache
            .config_key("github-actions", "job.concurrency")
            .is_none());
        // Counted in len() so the scan's "specs N" line reflects the lane.
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn a_conditional_config_key_spec_parses_from_its_wire_form() {
        let text = r#"{
            "config_keys": [
                {"format": "github-actions", "key": "workflow.concurrency",
                 "expect": {"kind": "when",
                            "guard": {"key": "workflow.publishes_image",
                                      "any_of": ["true"]},
                            "then": {"kind": "present"}},
                 "confidence": 0.9, "control": "RC-014"}
            ]
        }"#;
        let cache = SpecCache::load(text).unwrap();
        let spec = cache
            .config_key("github-actions", "workflow.concurrency")
            .unwrap();
        assert_eq!(
            spec.expect,
            ConfigExpect::When {
                guard: ConfigGuard {
                    key: "workflow.publishes_image".into(),
                    any_of: vec!["true".into()],
                },
                then: Box::new(ConfigExpect::Present),
            }
        );
    }

    #[test]
    fn control_factors_section_gives_each_control_its_codes() {
        let cache = SpecCache::load(
            r#"{"apis": [], "control_factors": [
                {"control": "RC-019", "factors": ["CF-0007", "CF-0021"]},
                {"control": "RC-020", "factors": ["CF-0003"]}
            ]}"#,
        )
        .unwrap();
        assert_eq!(cache.control_factors("RC-019"), ["CF-0007", "CF-0021"]);
        assert_eq!(cache.control_factors("RC-020"), ["CF-0003"]);
        assert!(
            cache.control_factors("RC-069").is_empty(),
            "no entry, no factors"
        );
        assert!(cache.control_factors("").is_empty());
    }

    #[test]
    fn spec_file_without_control_factors_section_still_parses() {
        // The publisher omits the key when nothing publishes, and every cache
        // older than the section lacks it: no factors, no error.
        let cache = SpecCache::load(r#"{"apis": [], "configs": []}"#).unwrap();
        assert!(cache.control_factors("RC-019").is_empty());
    }

    #[test]
    fn overlay_control_factors_replace_the_baseline_entry_per_control() {
        let mk = |entries: &[(&str, &str)]| SpecFile {
            control_factors: entries
                .iter()
                .map(|(c, f)| ControlFactors {
                    control: (*c).into(),
                    factors: vec![(*f).into()],
                })
                .collect(),
            ..Default::default()
        };
        let mut base = SpecCache::from_file(mk(&[("RC-019", "CF-0007"), ("RC-020", "CF-0003")]));
        base.merge(SpecCache::from_file(mk(&[("RC-019", "CF-0021")])));
        assert_eq!(base.control_factors("RC-019"), ["CF-0021"], "overlay wins");
        assert_eq!(base.control_factors("RC-020"), ["CF-0003"], "baseline kept");
    }

    #[test]
    fn spec_file_without_config_keys_section_still_parses() {
        // Backward compatibility: the shipped 2026 caches have no config_keys.
        let cache = SpecCache::load(r#"{"apis": [], "configs": [], "scopes": []}"#).unwrap();
        assert!(cache
            .config_key("github-actions", "job.timeout-minutes")
            .is_none());
    }

    #[test]
    fn config_key_merge_prefers_higher_confidence() {
        let mk = |confidence: f64, rationale: &str| SpecFile {
            config_keys: vec![ConfigKeySpec {
                format: "github-actions".into(),
                key: "job.timeout-minutes".into(),
                expect: ConfigExpect::Present,
                confidence,
                rationale: rationale.into(),
                control: String::new(),
                severity: String::new(),
                fix: String::new(),
                gate: String::new(),
            }],
            ..Default::default()
        };
        let mut base = SpecCache::from_file(mk(0.7, "base"));
        base.merge(SpecCache::from_file(mk(0.95, "better")));
        assert_eq!(
            base.config_key("github-actions", "job.timeout-minutes")
                .unwrap()
                .rationale,
            "better"
        );
        base.merge(SpecCache::from_file(mk(0.5, "worse")));
        assert_eq!(
            base.config_key("github-actions", "job.timeout-minutes")
                .unwrap()
                .rationale,
            "better",
            "a lower-confidence spec never displaces a higher one"
        );
    }

    #[test]
    fn a_pre_sentinel_cache_parses_and_declares_nothing() {
        // Compatibility: every cache in production predates the
        // field. It must parse, and the resulting spec must match NO value --
        // not "match leniently", not "match zero" -- so propagation's call-arg
        // mechanism is bit-for-bit what it was.
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"requests","method":"get","blocking":"yes",
                 "bounded_by":["call_arg"],"confidence":0.9}],"configs":[]}"#,
        )
        .expect("a cache without the section must still parse");
        let spec = cache.api(&("requests".into(), "get".into())).unwrap();
        assert!(spec.unbounded_sentinels.is_empty());
        for v in ["0", "None", "-1", ""] {
            assert!(
                !spec.is_unbounded_sentinel(v),
                "an undeclared spec must match nothing, including {v:?}"
            );
        }
    }

    // --- default bounds: the library's own fallback ---

    #[test]
    fn a_cache_without_the_default_bound_field_reads_as_unknown() {
        // Compatibility, direction one: every cache in production predates the
        // field. It must parse, and the resulting spec must claim NOTHING
        // about the library -- Unknown is what makes the renderer stop at the
        // half the search actually verified.
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"requests","method":"get","blocking":"yes",
                 "bounded_by":["call_arg"],"confidence":0.9}],"configs":[]}"#,
        )
        .expect("a cache without the field must still parse");
        let spec = cache.api(&("requests".into(), "get".into())).unwrap();
        assert_eq!(spec.default_bound, DefaultBound::Unknown);
    }

    /// A schema 2 spec: one measured default per package and exact version.
    const SCHEMA_2: &str = r#"{"apis":[
         {"type":"sdk.Client","method":"create","blocking":"yes","confidence":0.9,
          "default_bounds":[
            {"package":"sdk","version":"3.1.0","kind":"seconds","seconds":600,"attempts":3},
            {"package":"sdk","version":"3.2.0","kind":"none"}]},
         {"type":"subprocess","method":"run","blocking":"yes","confidence":0.9,
          "default_bounds":[{"package":"std","version":"3.14","kind":"none"}]},
         {"type":"sdk.Client","method":"close","blocking":"yes","confidence":0.9}],
       "configs":[]}"#;

    fn locked(version: &str) -> impl Fn(&str) -> LockedVersion + '_ {
        move |_| LockedVersion::One(version.to_string())
    }

    #[test]
    fn a_schema_2_spec_applies_the_entry_of_the_locked_version() {
        let cache = SpecCache::load(SCHEMA_2).unwrap();
        let spec = cache.api(&("sdk.Client".into(), "create".into())).unwrap();
        assert_eq!(
            spec.default_for(locked("3.1.0")),
            Some(VersionedDefault::Measured {
                package: "sdk".into(),
                version: "3.1.0".into(),
                bound: DefaultBound::Seconds {
                    seconds: 600.0,
                    attempts: 3
                },
            })
        );
        assert_eq!(
            spec.default_for(locked("3.2.0")),
            Some(VersionedDefault::Measured {
                package: "sdk".into(),
                version: "3.2.0".into(),
                bound: DefaultBound::None,
            })
        );
        // Schema 2 carries no unversioned value, so the old field is empty.
        assert_eq!(spec.default_bound, DefaultBound::Unknown);
    }

    #[test]
    fn another_locked_version_is_not_measured_and_borrows_no_value() {
        let cache = SpecCache::load(SCHEMA_2).unwrap();
        let spec = cache.api(&("sdk.Client".into(), "create".into())).unwrap();
        // 3.1.1 is one patch away from a measured 3.1.0: still not measured.
        assert_eq!(
            spec.default_for(locked("3.1.1")),
            Some(VersionedDefault::NotMeasured {
                package: "sdk".into(),
                locked: LockedVersion::One("3.1.1".into()),
            })
        );
        assert_eq!(
            spec.default_for(|_| LockedVersion::Unknown),
            Some(VersionedDefault::NotMeasured {
                package: "sdk".into(),
                locked: LockedVersion::Unknown,
            })
        );
        let two = LockedVersion::Several(vec!["3.1.0".into(), "3.2.0".into()]);
        assert_eq!(
            spec.default_for(|_| two.clone()),
            Some(VersionedDefault::NotMeasured {
                package: "sdk".into(),
                locked: two.clone(),
            })
        );
    }

    #[test]
    fn the_standard_library_is_keyed_on_std() {
        let cache = SpecCache::load(SCHEMA_2).unwrap();
        let spec = cache.api(&("subprocess".into(), "run".into())).unwrap();
        let asked = std::cell::RefCell::new(Vec::new());
        let got = spec.default_for(|p| {
            asked.borrow_mut().push(p.to_string());
            LockedVersion::One("3.14".into())
        });
        assert_eq!(asked.into_inner(), vec!["std".to_string()]);
        assert!(matches!(
            got,
            Some(VersionedDefault::Measured {
                bound: DefaultBound::None,
                ..
            })
        ));
    }

    #[test]
    fn a_spec_without_entries_or_with_only_unknown_ones_falls_back() {
        let cache = SpecCache::load(SCHEMA_2).unwrap();
        let spec = cache.api(&("sdk.Client".into(), "close".into())).unwrap();
        assert_eq!(spec.default_for(locked("3.1.0")), None);
        let unknown = SpecCache::load(
            r#"{"apis":[{"type":"t","method":"m","blocking":"yes","confidence":0.9,
                 "default_bounds":[{"package":"p","version":"1","kind":"unknown"}]}],
               "configs":[]}"#,
        )
        .unwrap();
        let spec = unknown.api(&("t".into(), "m".into())).unwrap();
        assert_eq!(spec.default_for(locked("1")), None);
    }

    #[test]
    fn entries_win_over_an_unversioned_value_on_the_same_spec() {
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"t","method":"m","blocking":"yes","confidence":0.9,
                 "default_bound":{"kind":"seconds","seconds":30},
                 "default_bounds":[{"package":"p","version":"1.0","kind":"none"}]}],
               "configs":[]}"#,
        )
        .unwrap();
        let spec = cache.api(&("t".into(), "m".into())).unwrap();
        assert_eq!(
            spec.default_for(locked("2.0")),
            Some(VersionedDefault::NotMeasured {
                package: "p".into(),
                locked: LockedVersion::One("2.0".into()),
            })
        );
    }

    #[test]
    fn a_schema_2_entry_round_trips() {
        let entry = VersionedDefaultBound {
            package: "github.com/jackc/pgx/v4".into(),
            version: "v4.18.3".into(),
            bound: DefaultBound::Seconds {
                seconds: 5.0,
                attempts: 1,
            },
        };
        let json = serde_json::to_string(&entry).unwrap();
        assert_eq!(
            json,
            r#"{"package":"github.com/jackc/pgx/v4","version":"v4.18.3","kind":"seconds","seconds":5.0}"#
        );
        assert_eq!(
            serde_json::from_str::<VersionedDefaultBound>(&json).unwrap(),
            entry
        );
    }

    #[test]
    fn the_three_default_bound_states_are_distinguishable_on_the_wire() {
        let cache = SpecCache::load(
            r#"{"apis":[
                 {"type":"requests","method":"get","blocking":"yes","confidence":0.9,
                  "default_bound":{"kind":"none"}},
                 {"type":"openai.OpenAI","method":"create","blocking":"yes","confidence":0.9,
                  "default_bound":{"kind":"seconds","seconds":600.0}},
                 {"type":"mystery","method":"call","blocking":"yes","confidence":0.9}
               ],"configs":[]}"#,
        )
        .unwrap();
        assert_eq!(
            cache
                .api(&("requests".into(), "get".into()))
                .unwrap()
                .default_bound,
            DefaultBound::None,
            "requests really does default to None; the spec must be able to say so"
        );
        assert_eq!(
            cache
                .api(&("openai.OpenAI".into(), "create".into()))
                .unwrap()
                .default_bound,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 1,
            },
            "openai 3.1.0 ships DEFAULT_TIMEOUT read=600"
        );
        assert_eq!(
            cache
                .api(&("mystery".into(), "call".into()))
                .unwrap()
                .default_bound,
            DefaultBound::Unknown
        );
    }

    #[test]
    fn a_cache_carrying_default_bounds_still_loads_where_the_field_is_unknown() {
        // Compatibility, direction two: a NEW cache read by an OLD binary.
        // Serde skips unknown fields, so the section is inert rather than a
        // parse failure -- which is why the envelope schema version does not
        // move for this change. Simulated by parsing a spec that also carries
        // a field this binary has never heard of.
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"requests","method":"get","blocking":"yes","confidence":0.9,
                 "default_bound":{"kind":"none"},"some_future_field":{"a":1}}],
               "configs":[],"some_future_section":[{"x":1}]}"#,
        )
        .expect("unknown fields and sections must be ignored, not rejected");
        let spec = cache.api(&("requests".into(), "get".into())).unwrap();
        assert_eq!(spec.default_bound, DefaultBound::None);
    }

    #[test]
    fn merge_carries_the_winning_specs_default_bound() {
        // The default bound rides the api entry, so the existing merge policy
        // decides it: a stale spec must not leave its (possibly wrong) library
        // claim behind on the winner.
        let mk = |confidence: f64, db: DefaultBound| SpecFile {
            apis: vec![ApiSpec {
                default_bound: db,
                default_bounds: vec![],
                ..api(Blocking::Yes, confidence)
            }],
            ..Default::default()
        };
        let mut base = SpecCache::from_file(mk(0.7, DefaultBound::None));
        base.merge(SpecCache::from_file(mk(
            0.95,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 1,
            },
        )));
        assert_eq!(
            base.api(&("t".into(), "Do".into())).unwrap().default_bound,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 1,
            }
        );
        base.merge(SpecCache::from_file(mk(0.5, DefaultBound::Unknown)));
        assert_eq!(
            base.api(&("t".into(), "Do".into())).unwrap().default_bound,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 1,
            },
            "a lower-confidence spec never displaces the winner's default bound"
        );
    }

    // --- blocking intent: waiting as the contract ---

    /// Compatibility, direction one. Every cache in the fleet predates this
    /// field; each must parse and behave EXACTLY as it does today, which for
    /// this field means "surface the finding".
    #[test]
    fn a_cache_without_blocking_intent_reads_as_incidental() {
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"uvicorn","method":"run","blocking":"yes",
                 "bounded_by":["none"],"confidence":1.0}],"configs":[]}"#,
        )
        .expect("a cache without the field must still parse");
        let spec = cache.api(&("uvicorn".into(), "run".into())).unwrap();
        assert_eq!(spec.blocking_intent, BlockingIntent::Incidental);
        assert_eq!(
            spec.blocking_intent.by_design_role(),
            None,
            "absence must never suppress"
        );
        assert_eq!(
            spec_gate(Some(spec)),
            None,
            "and the site is still decided from evidence, exactly as before"
        );
    }

    /// Compatibility, direction two: a NEW cache in an OLD binary. Serde skips
    /// unknown fields, so the section is inert rather than a parse failure —
    /// which is why the envelope schema version does not move.
    #[test]
    fn an_unknown_field_alongside_blocking_intent_is_ignored_not_rejected() {
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"uvicorn","method":"run","blocking":"yes","confidence":1.0,
                 "blocking_intent":{"kind":"by_design","role":"server_main_loop"},
                 "some_future_field":{"a":1}}],
               "configs":[],"some_future_section":[{"x":1}]}"#,
        )
        .expect("unknown fields and sections must be ignored, not rejected");
        assert_eq!(
            cache
                .api(&("uvicorn".into(), "run".into()))
                .unwrap()
                .blocking_intent,
            BlockingIntent::ByDesign {
                role: DesignRole::ServerMainLoop
            }
        );
    }

    #[test]
    fn the_declared_roles_parse_and_read_as_english() {
        let cache = SpecCache::load(
            r#"{"apis":[
                 {"type":"uvicorn","method":"run","blocking":"yes","confidence":1.0,
                  "blocking_intent":{"kind":"by_design","role":"server_main_loop"}},
                 {"type":"asyncio.AbstractEventLoop","method":"run_forever","blocking":"yes",
                  "confidence":1.0,"blocking_intent":{"kind":"by_design","role":"event_loop"}},
                 {"type":"queue.Queue","method":"get","blocking":"yes","confidence":1.0,
                  "blocking_intent":{"kind":"by_design","role":"blocking_queue"}},
                 {"type":"sys.stdout","method":"write","blocking":"yes","confidence":1.0,
                  "blocking_intent":{"kind":"by_design","role":"stream_write"}}
               ],"configs":[]}"#,
        )
        .unwrap();
        for (t, m, role, label) in [
            (
                "uvicorn",
                "run",
                DesignRole::ServerMainLoop,
                "server main loop",
            ),
            (
                "asyncio.AbstractEventLoop",
                "run_forever",
                DesignRole::EventLoop,
                "event loop",
            ),
            (
                "queue.Queue",
                "get",
                DesignRole::BlockingQueue,
                "blocking queue wait",
            ),
            (
                "sys.stdout",
                "write",
                DesignRole::StreamWrite,
                "stream write",
            ),
        ] {
            let spec = cache.api(&(t.into(), m.into())).unwrap();
            assert_eq!(spec.blocking_intent.by_design_role(), Some(role), "{t}.{m}");
            assert_eq!(role.label(), label);
        }
    }

    /// THE FIX. A by-design call resolves as not-applicable to the deadline
    /// control, the same way a non-blocking call does — so it never becomes a
    /// violation and never asks for a timeout that would be meaningless.
    #[test]
    fn a_by_design_spec_resolves_as_not_applicable_rather_than_violating() {
        let mut s = api(Blocking::Yes, 1.0);
        s.type_name = "uvicorn".into();
        s.method = "run".into();
        s.blocking_intent = BlockingIntent::ByDesign {
            role: DesignRole::ServerMainLoop,
        };
        let (v, why) = spec_gate(Some(&s)).expect("a by-design spec decides on its own");
        assert_eq!(v, Verdict::NotApplicable);
        assert!(v.is_resolved(), "and it is a CONCLUSION, not an abstention");
        assert!(why.starts_with(BY_DESIGN_PREFIX), "{why}");
        assert_eq!(
            by_design_label(&why),
            Some("uvicorn.run (server main loop)")
        );
        assert!(why.contains("waiting is the contract"), "{why}");
    }

    /// The regression that matters most: the genuine defects must be
    /// untouched. `requests` and `subprocess` carry no intent in the corpus,
    /// so they must still fall through to the evidence search.
    #[test]
    fn the_genuine_defect_classes_still_reach_the_evidence_search() {
        let cache = SpecCache::load(
            r#"{"apis":[
                 {"type":"requests","method":"post","blocking":"yes","bounded_by":["call_arg"],
                  "confidence":1.0,"default_bound":{"kind":"none"}},
                 {"type":"subprocess","method":"run","blocking":"yes","bounded_by":["call_arg"],
                  "confidence":1.0,"default_bound":{"kind":"none"}}
               ],"configs":[]}"#,
        )
        .unwrap();
        for (t, m) in [("requests", "post"), ("subprocess", "run")] {
            let spec = cache.api(&(t.into(), m.into())).unwrap();
            assert_eq!(spec.blocking_intent, BlockingIntent::Incidental);
            assert_eq!(
                spec_gate(Some(spec)),
                None,
                "{t}.{m} must still be decided from the evidence in the user's code"
            );
        }
    }

    /// Forward compatibility, and it fails in the SAFE direction. A newer
    /// corpus can carry a kind or a role this binary has never heard of; both
    /// must load, and both must leave the finding standing. An old binary may
    /// print noise; it may never hide a defect.
    #[test]
    fn an_unreadable_intent_never_suppresses_and_never_fails_the_artifact() {
        let cache = SpecCache::load(
            r#"{"apis":[
                 {"type":"a","method":"x","blocking":"yes","confidence":1.0,
                  "blocking_intent":{"kind":"some_future_kind"}},
                 {"type":"b","method":"x","blocking":"yes","confidence":1.0,
                  "blocking_intent":{"kind":"by_design","role":"some_future_role"}},
                 {"type":"c","method":"x","blocking":"yes","confidence":1.0,
                  "blocking_intent":{"kind":"by_design"}}
               ],"configs":[]}"#,
        )
        .expect("a future value must not take down the whole artifact");
        for t in ["a", "b", "c"] {
            let spec = cache.api(&(t.into(), "x".into())).unwrap();
            assert_eq!(
                spec.blocking_intent.by_design_role(),
                None,
                "{t}: an intent this binary cannot read must not suppress anything"
            );
            assert_eq!(spec_gate(Some(spec)), None, "{t}");
        }
    }

    /// A spec too shaky to decide that the call blocks is too shaky to decide
    /// WHY it blocks: it abstains and routes to an author, rather than
    /// silently removing the class from the report.
    #[test]
    fn a_low_confidence_by_design_spec_abstains_rather_than_suppressing() {
        let mut s = api(Blocking::Yes, 0.4);
        s.blocking_intent = BlockingIntent::ByDesign {
            role: DesignRole::ServerMainLoop,
        };
        let (v, why) = spec_gate(Some(&s)).unwrap();
        assert_eq!(v, Verdict::Abstain);
        assert_eq!(by_design_label(&why), None);
    }

    // --- capacity precondition ---

    #[test]
    fn a_cache_without_capacity_arg_declares_none() {
        let f: SpecFile = serde_json::from_str(
            r#"{"apis":[{"type":"queue.Queue","method":"put","blocking":"yes",
                 "bounded_by":["call_arg"],"confidence":1.0}],"configs":[]}"#,
        )
        .unwrap();
        assert_eq!(f.apis[0].capacity_arg, None);
        // Absent stays absent on the wire: a legacy spec round-trips.
        assert!(!serde_json::to_string(&f.apis[0])
            .unwrap()
            .contains("capacity_arg"));
    }

    #[test]
    fn capacity_arg_parses_with_and_without_a_position() {
        let f: SpecFile = serde_json::from_str(
            r#"{"apis":[
                 {"type":"queue.Queue","method":"put","blocking":"yes","confidence":1.0,
                  "capacity_arg":{"name":"maxsize","position":0}},
                 {"type":"k.Only","method":"put","blocking":"yes","confidence":1.0,
                  "capacity_arg":{"name":"capacity"}}
               ],"configs":[]}"#,
        )
        .unwrap();
        assert_eq!(
            f.apis[0].capacity_arg,
            Some(CapacityArg {
                name: "maxsize".into(),
                position: Some(0)
            })
        );
        assert_eq!(
            f.apis[1].capacity_arg,
            Some(CapacityArg {
                name: "capacity".into(),
                position: None
            })
        );
    }

    #[test]
    fn merge_carries_the_winning_specs_blocking_intent() {
        let mk = |confidence: f64, bi: BlockingIntent| SpecFile {
            apis: vec![ApiSpec {
                blocking_intent: bi,
                family: None,
                ..api(Blocking::Yes, confidence)
            }],
            ..Default::default()
        };
        let by_design = BlockingIntent::ByDesign {
            role: DesignRole::ServerMainLoop,
        };
        let mut base = SpecCache::from_file(mk(0.7, BlockingIntent::Incidental));
        base.merge(SpecCache::from_file(mk(0.95, by_design)));
        assert_eq!(
            base.api(&("t".into(), "Do".into()))
                .unwrap()
                .blocking_intent,
            by_design
        );
        base.merge(SpecCache::from_file(mk(0.5, BlockingIntent::Incidental)));
        assert_eq!(
            base.api(&("t".into(), "Do".into()))
                .unwrap()
                .blocking_intent,
            by_design,
            "a lower-confidence spec never displaces the winner's intent"
        );
    }

    /// The reason string is a consumed contract (coverage bucketing reads it),
    /// so the parser and the formatter are tested against each other.
    #[test]
    fn by_design_label_reads_back_only_a_by_design_reason() {
        assert_eq!(
            by_design_label("blocks by design: sys.stdout.write (stream write) \u{2014} waiting is the contract here, so no deadline is expected"),
            Some("sys.stdout.write (stream write)")
        );
        assert_eq!(
            by_design_label("no bound anywhere and the search was complete"),
            None
        );
        assert_eq!(by_design_label("spec: run does not block"), None);
    }

    #[test]
    fn declared_sentinels_parse_and_match_on_the_canonical_rendering() {
        let cache = SpecCache::load(
            r#"{"apis":[{"type":"requests","method":"get","blocking":"yes",
                 "bounded_by":["call_arg"],"confidence":0.9,
                 "unbounded_sentinels":["None","0"]}],"configs":[]}"#,
        )
        .unwrap();
        let spec = cache.api(&("requests".into(), "get".into())).unwrap();
        assert!(spec.is_unbounded_sentinel("None"));
        assert!(spec.is_unbounded_sentinel("0"));
        // Trimmed and case-insensitive on purpose: a loose match errs toward
        // NOT crediting a bound, the only safe direction on this property.
        assert!(spec.is_unbounded_sentinel(" none "));
        // A real timeout is still a real timeout.
        assert!(!spec.is_unbounded_sentinel("5"));
        assert!(!spec.is_unbounded_sentinel("None()"));
    }

    #[test]
    fn merge_carries_the_winning_specs_sentinels() {
        // Sentinels ride the api entry, so the merge policy that already
        // decides which spec wins decides which sentinel list is in effect --
        // a stale spec must not leave its knowledge behind on the winner.
        let mk = |confidence: f64, sentinels: Vec<String>| SpecFile {
            apis: vec![ApiSpec {
                unbounded_sentinels: sentinels,
                ..api(Blocking::Yes, confidence)
            }],
            ..Default::default()
        };
        let mut base = SpecCache::from_file(mk(0.7, vec![]));
        base.merge(SpecCache::from_file(mk(0.95, vec!["0".into()])));
        assert!(base
            .api(&("t".into(), "Do".into()))
            .unwrap()
            .is_unbounded_sentinel("0"));
        base.merge(SpecCache::from_file(mk(0.5, vec!["-1".into()])));
        let got = base.api(&("t".into(), "Do".into())).unwrap();
        assert!(
            got.is_unbounded_sentinel("0") && !got.is_unbounded_sentinel("-1"),
            "a lower-confidence spec never displaces the winner's sentinels"
        );
    }

    #[test]
    fn a_decorator_spec_declares_sentinels_for_the_names_it_governs() {
        // the decorator mechanism is ambient, so its sentinels
        // cannot ride the SITE's api spec -- a DB call inside a celery task
        // has no reason to mention celery. They ride a spec keyed on the
        // decorator's own identity, matched on the written callable's last
        // dotted segment, the only identity the retrievers' raw decorator
        // text carries.
        let cache = SpecCache::load(
            r#"{"apis":[],"decorators":[{"identity":"celery.shared_task",
                 "names":["shared_task","task"],"confidence":0.9,
                 "unbounded_sentinels":["0","None"]}]}"#,
        )
        .unwrap();
        assert!(cache.decorator_is_unbounded_sentinel("shared_task", "0"));
        assert!(cache.decorator_is_unbounded_sentinel("celery.shared_task", " none "));
        assert!(cache.decorator_is_unbounded_sentinel("app.task", "None"));
        assert!(!cache.decorator_is_unbounded_sentinel("shared_task", "120"));
        assert!(
            !cache.decorator_is_unbounded_sentinel("retry", "0"),
            "a decorator no spec governs declares nothing"
        );
        assert_eq!(cache.len(), 1, "the section counts toward the cache");
    }

    #[test]
    fn misuse_specs_load_merge_and_count() {
        let text = r#"{"apis":[],"configs":[],"misuse_shapes":[
            {"class":"discarded_error","type":"*","control":"RC-029","role":"violates",
             "confidence":0.9,"rationale":"base"},
            {"class":"discarded_error","type":"os.File.Close","control":"RC-029",
             "role":"violates","confidence":0.7,"rationale":"base"}]}"#;
        let mut cache = SpecCache::load(text).expect("misuse_shapes must parse");
        assert_eq!(cache.len(), 2, "the section counts toward the cache size");
        let overlay = r#"{"apis":[],"configs":[],"misuse_shapes":[
            {"class":"discarded_error","type":"os.File.Close","role":"allowed",
             "confidence":0.9,"rationale":"overlay"},
            {"class":"missing_await","type":"*","control":"RC-029","role":"violates",
             "severity":"low","confidence":0.9}]}"#;
        cache.merge(SpecCache::load(overlay).unwrap());
        let specs = cache.misuse_specs();
        assert_eq!(
            specs.len(),
            3,
            "same (class, type) merges, a new one is added"
        );
        let close = specs
            .iter()
            .find(|s| s.type_name == "os.File.Close")
            .unwrap();
        assert_eq!(
            close.role, "allowed",
            "a more confident overlay replaces the entry, role included"
        );
        assert!(
            specs[0].severity.is_empty(),
            "absent keeps the class default"
        );

        let empty = SpecCache::load(r#"{"apis":[],"configs":[]}"#).unwrap();
        assert!(empty.misuse_specs().is_empty());
    }

    #[test]
    fn a_cache_without_a_decorators_section_declares_nothing() {
        let cache = SpecCache::load(r#"{"apis":[],"configs":[]}"#).unwrap();
        assert!(!cache.decorator_is_unbounded_sentinel("shared_task", "0"));
    }

    #[test]
    fn a_low_confidence_decorator_spec_decides_nothing() {
        let cache = SpecCache::load(
            r#"{"decorators":[{"identity":"celery.shared_task",
                 "names":["shared_task"],"confidence":0.3,
                 "unbounded_sentinels":["0"]}]}"#,
        )
        .unwrap();
        assert!(!cache.decorator_is_unbounded_sentinel("shared_task", "0"));
    }

    #[test]
    fn decorator_specs_merge_by_identity_preferring_confidence() {
        let mk = |confidence: f64, sentinels: Vec<&str>| SpecFile {
            decorators: vec![DecoratorSpec {
                identity: "celery.shared_task".into(),
                names: vec!["shared_task".into()],
                unbounded_sentinels: sentinels.into_iter().map(String::from).collect(),
                confidence,
                rationale: String::new(),
            }],
            ..Default::default()
        };
        let mut base = SpecCache::from_file(mk(0.7, vec!["None"]));
        base.merge(SpecCache::from_file(mk(0.95, vec!["0"])));
        assert!(base.decorator_is_unbounded_sentinel("shared_task", "0"));
        assert!(!base.decorator_is_unbounded_sentinel("shared_task", "None"));
        base.merge(SpecCache::from_file(mk(0.6, vec!["-1"])));
        assert!(
            !base.decorator_is_unbounded_sentinel("shared_task", "-1"),
            "a lower-confidence spec never displaces the winner"
        );
        assert_eq!(base.len(), 1);
    }

    #[test]
    fn spec_applicability_defaults_to_classic_call_sites_only() {
        // G3: every existing spec was authored against G1 client
        // call sites. An undeclared site_kinds list must therefore keep the
        // spec scoped to classic sites — silently re-applying a call-site spec
        // to a background-job registration would multiply an unreviewed
        // judgment across a surface it never covered.
        let s = api(Blocking::Yes, 0.9);
        assert!(s.applies_to(""), "default specs govern classic call sites");
        assert!(
            !s.applies_to("background_job"),
            "a spec that never declared job-altitude applicability must not decide job sites"
        );
    }

    #[test]
    fn emission_specs_merge_on_identity_preferring_confidence() {
        let e = |conf: f64, rationale: &str| EmissionSpec {
            type_name: "log/slog.Logger".into(),
            category: "log".into(),
            control: "RC-061".into(),
            role: "satisfies".into(),
            confidence: conf,
            rationale: rationale.into(),
        };
        let mut base = SpecCache::from_file(SpecFile {
            apis: vec![],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![e(0.7, "base")],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        });
        base.merge(SpecCache::from_file(SpecFile {
            apis: vec![],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![
                e(0.9, "better"),
                EmissionSpec {
                    type_name: "except_handler".into(),
                    category: "error_capture".into(),
                    control: "RC-027".into(),
                    role: "violates".into(),
                    confidence: 0.9,
                    rationale: "new".into(),
                },
            ],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        }));
        let specs = base.emission_specs();
        assert_eq!(specs.len(), 2, "same identity merges, new identity appends");
        let slog = specs
            .iter()
            .find(|s| s.type_name == "log/slog.Logger")
            .unwrap();
        assert_eq!(slog.rationale, "better", "higher confidence wins");
    }

    #[test]
    fn construction_bound_specs_load_merge_and_count() {
        let text = r#"{
            "apis": [],
            "configs": [],
            "construction_bounds": [
                {"type": "database/sql.DB", "class": "pool", "control": "RC-055",
                 "bounded_by": ["SetMaxOpenConns"], "unbounded_values": ["0"],
                 "confidence": 0.7, "rationale": "base"}
            ]
        }"#;
        let mut cache = SpecCache::load(text).expect("construction_bounds must parse");
        assert_eq!(cache.len(), 1, "the section counts toward the cache size");
        let overlay = r#"{"apis":[],"configs":[],"construction_bounds":[
            {"type":"database/sql.DB","class":"pool","control":"RC-055",
             "bounded_by":["SetMaxOpenConns","SetMaxIdleConns"],"confidence":0.9,"rationale":"overlay"},
            {"type":"queue.Queue","class":"queue","control":"RC-055","bounded_by":["maxsize","arg0"],
             "confidence":0.9,"rationale":"new"}]}"#;
        cache.merge(SpecCache::load(overlay).unwrap());
        let specs = cache.construction_bound_specs();
        assert_eq!(specs.len(), 2, "same identity merges, a new one is added");
        assert_eq!(specs[0].rationale, "overlay", "higher confidence wins");
        assert!(specs[0].unbounded_values.is_empty());
        assert!(
            !specs[0].default_bounded,
            "absent means the default is no limit"
        );

        let empty = SpecCache::load(r#"{"apis":[],"configs":[]}"#).unwrap();
        assert!(empty.construction_bound_specs().is_empty());
    }

    #[test]
    fn emission_specs_load_from_the_spec_file() {
        // G4: the spec file gains an additive `emissions` list.
        // Old caches (no field) load with an empty list; a cache carrying
        // entries exposes them through the accessor and counts them in len().
        let text = r#"{
            "apis": [],
            "configs": [],
            "emissions": [
                {"type": "log/slog.Logger", "category": "log", "control": "RC-027",
                 "role": "satisfies", "confidence": 0.9, "rationale": "structured log emission"},
                {"type": "except_handler", "category": "error_capture", "control": "RC-027",
                 "role": "violates", "confidence": 0.9,
                 "rationale": "an error path with no emission swallows the failure"}
            ]
        }"#;
        let cache = SpecCache::load(text).expect("emissions must parse");
        assert_eq!(cache.len(), 2, "emission specs count toward the cache size");
        let specs = cache.emission_specs();
        assert_eq!(specs.len(), 2);
        assert_eq!(specs[0].type_name, "log/slog.Logger");
        assert_eq!(specs[0].role, "satisfies");
        assert_eq!(specs[1].role, "violates");

        let empty = SpecCache::load(r#"{"apis":[],"configs":[]}"#).unwrap();
        assert!(
            empty.emission_specs().is_empty(),
            "a pre-G4 cache has no emission specs"
        );
    }

    #[test]
    fn config_expect_serde_round_trips_every_variant() {
        // The expect grammar is the factory's authoring contract; a variant
        // that cannot round-trip would corrupt the signed cache silently.
        let variants = vec![
            ConfigExpect::Present,
            ConfigExpect::Absent,
            ConfigExpect::Equals {
                value: "false".into(),
            },
            ConfigExpect::OneOf {
                values: vec!["a".into(), "b".into()],
            },
            ConfigExpect::Pattern {
                name: "sha40".into(),
            },
            ConfigExpect::AtLeast { value: 2.0 },
            ConfigExpect::AtMost { value: 60.0 },
            ConfigExpect::When {
                guard: ConfigGuard {
                    key: "workflow.publishes_image".into(),
                    any_of: vec!["true".into()],
                },
                then: Box::new(ConfigExpect::Present),
            },
            ConfigExpect::NotEquals {
                value: "default".into(),
            },
            ConfigExpect::DurationAtLeast { value: "1m".into() },
            ConfigExpect::DurationAtMost {
                value: "10m".into(),
            },
        ];
        for v in variants {
            let json = serde_json::to_string(&v).unwrap();
            let back: ConfigExpect = serde_json::from_str(&json).unwrap();
            assert_eq!(v, back, "{json}");
        }
    }

    #[test]
    fn config_expect_names_the_new_kinds_in_snake_case() {
        // The wire names the factory authors against.
        for (json, want) in [
            (
                r#"{"kind":"not_equals","value":"0"}"#,
                ConfigExpect::NotEquals { value: "0".into() },
            ),
            (
                r#"{"kind":"duration_at_most","value":"10m"}"#,
                ConfigExpect::DurationAtMost {
                    value: "10m".into(),
                },
            ),
            (
                r#"{"kind":"duration_at_least","value":"1m"}"#,
                ConfigExpect::DurationAtLeast { value: "1m".into() },
            ),
            (r#"{"kind":"absent"}"#, ConfigExpect::Absent),
        ] {
            assert_eq!(serde_json::from_str::<ConfigExpect>(json).unwrap(), want);
        }
    }

    #[test]
    fn an_unknown_expect_kind_does_not_fail_the_whole_cache() {
        // One spec from a newer factory must cost one key, not every spec in
        // the artifact.
        let cache = SpecCache::load(
            r#"{"config_keys": [
                {"format": "flux", "key": "a", "expect": {"kind": "from_the_future", "n": 1}},
                {"format": "flux", "key": "b", "expect": {"kind": "present"}}
            ]}"#,
        )
        .expect("an unknown kind degrades, it does not abort the load");
        assert_eq!(
            cache.config_key("flux", "a").unwrap().expect,
            ConfigExpect::Unknown
        );
        assert_eq!(
            cache.config_key("flux", "b").unwrap().expect,
            ConfigExpect::Present
        );
    }

    #[test]
    fn declared_site_kinds_scope_the_spec_exactly() {
        let mut job_only = api(Blocking::Yes, 0.9);
        job_only.site_kinds = vec!["background_job".into()];
        assert!(job_only.applies_to("background_job"));
        assert!(
            !job_only.applies_to(""),
            "a job-altitude spec must not leak onto classic call sites"
        );

        // Both altitudes, declared explicitly: "" is the classic call site.
        let mut both = api(Blocking::Yes, 0.9);
        both.site_kinds = vec![String::new(), "background_job".into()];
        assert!(both.applies_to("") && both.applies_to("background_job"));
        assert!(
            !both.applies_to("server_entry"),
            "undeclared kinds stay out"
        );
    }

    #[test]
    fn server_specs_ride_the_spec_file_and_low_confidence_ones_are_ignored() {
        // G2: the controls that ride the server-entry lane
        // (RC-020 health checks, RC-069 rate limiting, RC-018 degraded
        // response) are spec-driven like everything else. A spec below the
        // confidence floor decides nothing — spec error is multiplied.
        let text = r#"{
            "apis": [], "configs": [],
            "server": [
                {"control":"RC-020","kind":"health_path",
                 "patterns":["/healthz","/health"],
                 "confidence":0.9,"rationale":"seed"},
                {"control":"RC-069","kind":"rate_limit_middleware",
                 "patterns":["ratelimit"],
                 "confidence":0.3,"rationale":"too shaky to apply"}
            ]
        }"#;
        let cache = SpecCache::load(text).unwrap();
        let usable: Vec<_> = cache.server_specs().collect();
        assert_eq!(usable.len(), 1, "the 0.3-confidence spec must be ignored");
        assert_eq!(usable[0].control, "RC-020");
        assert_eq!(usable[0].kind, SERVER_KIND_HEALTH_PATH);
        assert_eq!(usable[0].patterns, vec!["/healthz", "/health"]);
    }

    #[test]
    fn a_spec_file_without_a_server_section_still_loads() {
        // Every production cache today predates the section; it must default.
        let cache = SpecCache::load(r#"{"apis":[],"configs":[]}"#).unwrap();
        assert_eq!(cache.server_specs().count(), 0);
    }

    #[test]

    fn client_family_classifies_the_real_corpus_types() {
        use super::{client_family, Family};
        for t in [
            "typeorm.QueryRunner",
            "typeorm.Repository",
            "typeorm.DataSource",
            "GlobalWorkspaceDataSource",
            "kysely.RawBuilder",
            "kysely.SelectQueryBuilder",
            "github.com/jackc/pgx/v5/pgxpool.Pool",
            "database/sql.Tx",
        ] {
            assert_eq!(client_family(t), Some(Family::Database), "{t}");
        }
        for t in [
            "ExifTool",
            "PendingEvents",
            "imapflow.ImapFlow",
            "E2BDriver",
            "sharp.Sharp",
        ] {
            assert_ne!(client_family(t), Some(Family::Database), "{t}");
        }
        assert_eq!(client_family("axios.AxiosInstance"), Some(Family::Http));
        assert_eq!(client_family("ioredis.Redis"), Some(Family::Cache));
    }

    // --- section counts ---

    /// `len()` sums every section, so a vocabulary-only artifact (scopes,
    /// config keys, emissions, and NO apis) reads as populated.
    #[test]
    fn api_count_counts_the_apis_section_alone() {
        let mut c = cache(vec![("t", Bounds::WholeCall, Scope::ThisClient, 0.9)]);
        assert_eq!(c.api_count(), 0);
        assert_eq!(c.config_count(), 1);
        assert_eq!(c.len(), 1, "len() is the sum of every section");

        c.merge(SpecCache::from_file(SpecFile {
            apis: vec![api(Blocking::Yes, 0.9)],
            configs: vec![],
            scopes: vec![],
            config_keys: vec![],
            server: vec![],
            emissions: vec![],
            construction_bounds: vec![],
            decorators: vec![],
            misuse_shapes: vec![],
            control_factors: vec![],
        }));
        assert_eq!(c.api_count(), 1);
        assert_eq!(c.config_count(), 1);
    }

    #[test]
    fn default_attempts_read_as_one_and_round_trip() {
        let absent: DefaultBound =
            serde_json::from_str(r#"{"kind":"seconds","seconds":600}"#).unwrap();
        assert_eq!(
            absent,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 1,
            }
        );
        assert_eq!(absent.total_seconds(), Some(600.0));

        let three: DefaultBound =
            serde_json::from_str(r#"{"kind":"seconds","seconds":600,"attempts":3}"#).unwrap();
        assert_eq!(
            three,
            DefaultBound::Seconds {
                seconds: 600.0,
                attempts: 3,
            }
        );
        assert_eq!(three.total_seconds(), Some(1800.0));
        assert!(serde_json::to_string(&three)
            .unwrap()
            .contains(r#""attempts":3"#));

        let one = serde_json::to_string(&absent).unwrap();
        assert!(!one.contains("attempts"), "{one}");
        assert_eq!(DefaultBound::None.total_seconds(), None);
        assert_eq!(DefaultBound::Unknown.total_seconds(), None);
    }

    #[test]
    fn zero_default_attempts_fail_to_deserialize() {
        let err = serde_json::from_str::<DefaultBound>(
            r#"{"kind":"seconds","seconds":600,"attempts":0}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("attempts"), "{err}");
    }
}
