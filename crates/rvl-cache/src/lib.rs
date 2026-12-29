//! Spec-cache distribution: versioning, signing, sync.
//!
//! The cache artifact is a signed envelope. Verification happens at fetch AND
//! at load; a missing signature is a failed signature; there is no bypass
//! flag. A verification failure quarantines the artifact under `rejected/`
//! and the scanner continues on the last-good copy. An artifact whose schema
//! is newer than this binary supports never fails the scan: the last-good
//! cache stays active and a single upgrade hint line is emitted. Too-new
//! artifacts are deliberately NOT quarantined — `rejected/` holds trust
//! failures only, and a signed artifact that merely needs a newer binary is
//! not a trust failure.

pub mod auto;
pub mod model;

use base64::Engine;
use ed25519_dalek::Verifier;
use rvl_core::civil::{civil_from_days, days_from_civil};
use rvl_core::BIN;
use serde::Deserialize;
use sha2::Digest;
use std::path::{Path, PathBuf};

/// Highest envelope schema this binary can consume. Anything at or below is
/// accepted (single bound: one check at install and load, no asymmetric
/// range logic); anything above triggers the upgrade-hint path.
///
/// Schema 2 gives an API spec's default bound per package and exact version
/// (`rvl_spec::ApiSpec::default_bounds`). Schema 1 is still read exactly as
/// before: the server moves to schema 2 only after a release that reads it has
/// shipped, so every install keeps updating across the switch. Reading schema 1
/// is removed in a later change, once the server serves schema 2.
pub const SUPPORTED_SCHEMA: u32 = 2;

/// Quarantined artifact pairs kept in `rejected/` (oldest pruned first) so a
/// broken or hostile server cannot grow the directory without bound.
pub const REJECTED_KEEP: usize = 8;

/// Days after which the staleness note appears in coverage output.
pub const STALENESS_DAYS: i64 = 14;

const ARTIFACT: &str = "specs.json";
const SIG: &str = "specs.json.sig";

/// The signed cache artifact: schema integer + factory-assigned date-serial
/// content version + the spec payload (opaque to this crate).
///
/// Only obtain one via [`CacheStore::load`]/[`CacheStore::install`] — reading
/// the cache files directly would sidestep signature verification.
///
/// UNKNOWN FIELDS ARE IGNORED, deliberately, and there is no
/// `deny_unknown_fields` here. That is the forward-compatibility contract: the
/// factory may add a purely additive envelope section without bumping
/// [`SUPPORTED_SCHEMA`], and a binary too old to know the section keeps
/// working on the same artifact instead of pinning itself to its last-good
/// cache. `judgments` below is the first section to use it.
#[derive(Debug, Deserialize)]
pub struct Envelope {
    pub schema: u32,
    /// Date-serial, e.g. "2026-07-30.2" (factory-assigned, hash-addressed).
    pub content_version: String,
    /// The spec payload the scan engine consumes (engine port wires this up;
    /// opaque JSON here so this crate never depends on spec internals).
    pub specs: serde_json::Value,
    /// The ratified judgments corpus: what a resolved, violating finding MEANS
    /// — its severity, its control, its fix.
    ///
    /// A spec answers only "is this call bounded". Grading is a separate layer,
    /// and until the factory published it here the scanner could read it only
    /// from an optional `--judgments` file, so an out-of-the-box scan had
    /// nothing to grade findings with and every class surfaced as advisory —
    /// the gate could not fire no matter what the scan found.
    ///
    /// Opaque JSON for the same reason `specs` is: this crate distributes and
    /// verifies artifacts, it does not know what a judgment is. Triage owns
    /// that type.
    ///
    /// `#[serde(default)]`, so an artifact published before this section
    /// existed — every cache in the field today — loads unchanged and grades
    /// nothing, exactly as it does now. Absence is a valid state, never an
    /// error: no judgments means advisory, and advisory is the floor.
    #[serde(default)]
    pub judgments: Option<serde_json::Value>,
}

/// Pinned verifying keys (additive rotation: new keys append, old keys stay
/// until every signed artifact in the field has rolled).
pub struct Keyset {
    keys: Vec<ed25519_dalek::VerifyingKey>,
}

/// The pinned keyset, in additive-rotation order. Rotation is ADDITIVE: a new
/// key appends to this list, and an old key stays pinned until every signed
/// artifact in the field has rolled to a newer one — so the constant carries
/// the production verifying key alongside the dev key, not "dev keys" alone.
///
/// 2. Everything api.revelara.ai publishes is signed with this key.
pub const PINNED_KEYSET_HEX: &[&str] = &[
    "aebac9ca1b7bf75b4848320858eceb1ce421ff152870f01fcdcb8e6be8514e9a",
    "93a81234519c962485e71c82e2cf20b7ad9eed55983cab62ae4461af425c5967",
];

impl Keyset {
    pub fn from_hex(keys_hex: &[&str]) -> anyhow::Result<Self> {
        let mut keys = Vec::with_capacity(keys_hex.len());
        for k in keys_hex {
            let raw: [u8; 32] = hex::decode(k)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("pinned key is not 32 bytes"))?;
            keys.push(ed25519_dalek::VerifyingKey::from_bytes(&raw)?);
        }
        anyhow::ensure!(!keys.is_empty(), "empty keyset");
        Ok(Self { keys })
    }

    /// Verify `bytes` against a base64 detached signature with any pinned key.
    /// `None` (missing signature) is a failed signature by definition.
    pub fn verify_detached(&self, bytes: &[u8], sig_b64: Option<&str>) -> anyhow::Result<()> {
        let sig_b64 = sig_b64.ok_or_else(|| anyhow::anyhow!("missing signature"))?;
        let raw: [u8; 64] = base64::engine::general_purpose::STANDARD
            .decode(sig_b64.trim())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("signature is not 64 bytes"))?;
        let sig = ed25519_dalek::Signature::from_bytes(&raw);
        for key in &self.keys {
            if key.verify(bytes, &sig).is_ok() {
                return Ok(());
            }
        }
        anyhow::bail!("signature does not verify against any pinned key")
    }
}

/// Where a loaded cache came from.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadSource {
    Current,
    LastGood,
}

#[derive(Debug)]
pub struct Loaded {
    pub envelope: Envelope,
    pub source: LoadSource,
    /// sha256 of the loaded artifact bytes (computed from the bytes already
    /// in hand — status display needs it without a second disk read).
    pub artifact_sha256: String,
    /// One upgrade hint line when current is newer-schema than supported.
    pub upgrade_hint: Option<String>,
    /// Staleness note for coverage output, when the content is old.
    pub staleness_note: Option<String>,
}

/// Which tier a [`Loaded`] came from. The store does not know, so the caller
/// says, and every line printed about a tier carries its label: a
/// stale OSS tier beside a current commercial tier must not read as a warning
/// about the commercial one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Commercial,
    Oss,
}

impl Loaded {
    /// The one "this cache is loaded" line: `<tier> <version> (schema, source)`.
    pub fn summary_line(&self, tier: Tier) -> String {
        let label = match tier {
            Tier::Commercial => "spec cache",
            Tier::Oss => "oss tier",
        };
        format!(
            "{label} {} (schema {}, {:?})",
            self.envelope.content_version, self.envelope.schema, self.source
        )
    }

    /// The staleness note, labeled when it is not about the commercial tier.
    pub fn staleness_line(&self, tier: Tier) -> Option<String> {
        let note = self.staleness_note.as_ref()?;
        Some(match tier {
            Tier::Commercial => note.clone(),
            Tier::Oss => format!("oss tier: {note}"),
        })
    }
}

/// On-disk layout under a root dir:
/// `current/specs.json` + `current/specs.json.sig`, mirrored in `last-good/`,
/// quarantined artifacts in `rejected/`.
pub struct CacheStore {
    root: PathBuf,
}

/// Outcome of a sync attempt. Sync never fails a scan.
#[derive(Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    /// RVL_OFFLINE=1: no fetch attempted.
    Offline,
    /// Hash-conditional GET returned not-modified.
    UpToDate,
    /// New artifact verified and installed.
    Installed { content_version: String },
    /// Fetched artifact needs a newer binary; current cache kept.
    SchemaTooNew { hint: String },
    /// Fetched artifact failed verification; quarantined, last state kept.
    Rejected { reason: String },
    /// Network or server error; last state kept.
    FetchFailed { reason: String },
    /// The server answered 404 for the artifact at `url`: it has never
    /// published a spec cache. Not a network fault, so a retry does not help;
    /// last state kept.
    NotPublished { url: String },
    /// Verified artifact could not be written into place. The store may be
    /// mid-rotation: a verifiable copy survives in current or last-good and
    /// load() re-verifies whichever it finds.
    InstallFailed { reason: String },
}

/// What a fetcher returned.
pub enum Fetched {
    NotModified,
    New {
        bytes: Vec<u8>,
        sig_b64: String,
    },
    /// HTTP 404 for the artifact at `url`: nothing has been published there.
    NotPublished {
        url: String,
    },
}

/// Transport abstraction: HTTP in production, in-memory in tests.
pub trait Fetcher {
    /// `current_hash` is the sha256 hex of the installed artifact, sent as a
    /// conditional so an unchanged artifact costs one 304.
    fn fetch(&self, current_hash: Option<&str>) -> anyhow::Result<Fetched>;
}

impl CacheStore {
    pub fn open(root: &Path) -> anyhow::Result<Self> {
        std::fs::create_dir_all(root)?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    /// A store over `root` that does not create it, for a caller that only
    /// reads: loading an absent store fails as loading an empty one does.
    pub fn existing(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
        }
    }

    /// The store's root directory (where the auto-sync state lives).
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    /// A sibling store rooted in a subdirectory of this store's root — how
    /// the OSS tier lives beside the commercial one without
    /// touching the commercial layout.
    pub fn subdir_store(&self, name: &str) -> anyhow::Result<CacheStore> {
        CacheStore::open(&self.root.join(name))
    }

    /// Whether an artifact sits in either slot, verified or not. False is the
    /// cache a first run has: nothing was ever synced or imported here.
    pub fn is_installed(&self) -> bool {
        ["current", "last-good"]
            .iter()
            .any(|slot| self.dir(slot).join(ARTIFACT).is_file())
    }

    /// sha256 hex of the currently installed artifact bytes, if any.
    pub fn current_hash(&self) -> Option<String> {
        std::fs::read(self.dir("current").join(ARTIFACT))
            .ok()
            .map(|b| sha256_hex(&b))
    }

    fn quarantine(&self, bytes: &[u8], sig_b64: &str) {
        let rejected = self.dir("rejected");
        let _ = std::fs::create_dir_all(&rejected);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let _ = std::fs::write(rejected.join(format!("{stamp}-{ARTIFACT}")), bytes);
        let _ = std::fs::write(rejected.join(format!("{stamp}-{SIG}")), sig_b64);
        self.prune_rejected();
    }

    /// Quarantine a whole slot by renaming its files (preserves the exact
    /// bytes that failed verification, no re-read) and remove the slot.
    fn quarantine_slot(&self, slot: &str) {
        let rejected = self.dir("rejected");
        let _ = std::fs::create_dir_all(&rejected);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let dir = self.dir(slot);
        let _ = std::fs::rename(
            dir.join(ARTIFACT),
            rejected.join(format!("{stamp}-{ARTIFACT}")),
        );
        let _ = std::fs::rename(dir.join(SIG), rejected.join(format!("{stamp}-{SIG}")));
        let _ = std::fs::remove_dir_all(&dir);
        self.prune_rejected();
    }

    /// Keep `rejected/` bounded: a broken or hostile server must not grow it
    /// without limit. Oldest entries go first (millisecond-stamp prefixes
    /// sort lexicographically within a fixed digit width, and even across
    /// widths "old enough to matter" beats false precision here).
    fn prune_rejected(&self) {
        let rejected = self.dir("rejected");
        let Ok(entries) = std::fs::read_dir(&rejected) else {
            return;
        };
        let mut names: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        names.sort();
        let excess = names.len().saturating_sub(REJECTED_KEEP * 2);
        for path in names.into_iter().take(excess) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// The one wording for the one condition, wherever it is detected.
    fn schema_hint(env: &Envelope, active: &str) -> String {
        format!(
            "spec cache {} uses schema {} (this binary supports up to {SUPPORTED_SCHEMA}); \
             upgrade {BIN} to use it — continuing on {active}",
            env.content_version, env.schema
        )
    }

    /// Parse + schema-check an already-verified artifact.
    fn accept(&self, bytes: &[u8]) -> Result<Envelope, SyncOutcome> {
        let env: Envelope = serde_json::from_slice(bytes).map_err(|e| {
            self.quarantine(bytes, "");
            SyncOutcome::Rejected {
                reason: format!("verified but unparseable envelope: {e}"),
            }
        })?;
        if env.schema > SUPPORTED_SCHEMA {
            // Valid, signed, just needs a newer binary. Not quarantined, not
            // installed: current stays active, the user gets one hint line.
            return Err(SyncOutcome::SchemaTooNew {
                hint: Self::schema_hint(&env, "the current cache"),
            });
        }
        Ok(env)
    }

    /// Verify + parse + atomically install an artifact; previous current
    /// becomes last-good. A bad signature quarantines to `rejected/` and
    /// leaves the store untouched. A newer-schema artifact is not installed
    /// (current stays) — the caller gets the upgrade hint via the outcome.
    pub fn install(&self, bytes: &[u8], sig_b64: &str, keyset: &Keyset) -> SyncOutcome {
        if let Err(e) = keyset.verify_detached(bytes, Some(sig_b64)) {
            self.quarantine(bytes, sig_b64);
            return SyncOutcome::Rejected {
                reason: e.to_string(),
            };
        }
        let env = match self.accept(bytes) {
            Ok(env) => env,
            Err(outcome) => return outcome,
        };

        // Stage in a temp dir, then swap: incoming -> current -> last-good.
        // Rename is atomic per path; a crash mid-sequence leaves a verifiable
        // copy in either current or last-good, and load() re-verifies anyway.
        let staged = self.dir("incoming");
        let res: anyhow::Result<()> = (|| {
            let _ = std::fs::remove_dir_all(&staged);
            std::fs::create_dir_all(&staged)?;
            std::fs::write(staged.join(ARTIFACT), bytes)?;
            std::fs::write(staged.join(SIG), sig_b64)?;
            let current = self.dir("current");
            let last_good = self.dir("last-good");
            if current.exists() {
                let _ = std::fs::remove_dir_all(&last_good);
                std::fs::rename(&current, &last_good)?;
            }
            std::fs::rename(&staged, &current)?;
            Ok(())
        })();
        match res {
            Ok(()) => SyncOutcome::Installed {
                content_version: env.content_version,
            },
            Err(e) => SyncOutcome::InstallFailed {
                reason: e.to_string(),
            },
        }
    }

    /// Read + verify one slot; missing sig file = failed sig.
    fn load_slot(&self, slot: &str, keyset: &Keyset) -> anyhow::Result<(Vec<u8>, Envelope)> {
        let dir = self.dir(slot);
        let bytes = std::fs::read(dir.join(ARTIFACT))?;
        let sig = std::fs::read_to_string(dir.join(SIG)).ok();
        keyset.verify_detached(&bytes, sig.as_deref())?;
        let env: Envelope = serde_json::from_slice(&bytes)?;
        Ok((bytes, env))
    }

    /// Load for a scan: verify at load, fall back to last-good on any
    /// failure (quarantining the bad slot), never scan on unverified data.
    pub fn load(&self, keyset: &Keyset, today: &str) -> anyhow::Result<Loaded> {
        let mut upgrade_hint = None;
        match self.load_slot("current", keyset) {
            Ok((bytes, env)) if env.schema <= SUPPORTED_SCHEMA => {
                return Ok(Loaded {
                    staleness_note: staleness_note(&env.content_version, today),
                    artifact_sha256: sha256_hex(&bytes),
                    envelope: env,
                    source: LoadSource::Current,
                    upgrade_hint: None,
                });
            }
            Ok((_, env)) => {
                // Signed and intact but too new for this binary.
                upgrade_hint = Some(Self::schema_hint(&env, "last-good"));
            }
            Err(_) if self.dir("current").exists() => {
                // Bad current: quarantine it by rename (the exact bytes that
                // failed, no re-read) and fall through to last-good.
                self.quarantine_slot("current");
            }
            Err(_) => {}
        }
        let (bytes, env) = self.load_slot("last-good", keyset).map_err(|e| {
            // A tampered last-good deserves the same forensic capture.
            if self.dir("last-good").exists() {
                self.quarantine_slot("last-good");
            }
            anyhow::anyhow!(
                "no verifiable spec cache (current failed, last-good: {e}); \
                 run '{BIN} sync' or '{BIN} cache import'"
            )
        })?;
        anyhow::ensure!(
            env.schema <= SUPPORTED_SCHEMA,
            "last-good cache schema {} unsupported",
            env.schema
        );
        Ok(Loaded {
            staleness_note: staleness_note(&env.content_version, today),
            artifact_sha256: sha256_hex(&bytes),
            envelope: env,
            source: LoadSource::LastGood,
            upgrade_hint,
        })
    }

    /// Air-gapped import: identical verification, no bypass.
    pub fn import(
        &self,
        artifact: &Path,
        sig: &Path,
        keyset: &Keyset,
    ) -> anyhow::Result<SyncOutcome> {
        let bytes = std::fs::read(artifact)?;
        let sig_b64 = std::fs::read_to_string(sig)?;
        Ok(self.install(&bytes, &sig_b64, keyset))
    }
}

/// Is the offline kill switch set? (value semantics: "1" only)
pub fn offline_from_env(value: Option<&str>) -> bool {
    value == Some("1")
}

/// Today as "YYYY-MM-DD" (UTC), for [`CacheStore::load`]'s staleness check.
pub fn today_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    civil_from_days((secs / 86400) as i64)
}

/// Staleness note when `content_version`'s date is more than
/// [`STALENESS_DAYS`] before `today` (both "YYYY-MM-DD" prefixes).
pub fn staleness_note(content_version: &str, today: &str) -> Option<String> {
    let minted = days_from_civil(content_version.get(..10)?)?;
    let now = days_from_civil(today.get(..10)?)?;
    let age = now - minted;
    // The full version, not only its date: two tiers load in one scan, and
    // the note must match the loaded line of the cache it measured.
    (age > STALENESS_DAYS).then(|| {
        format!("spec cache {content_version} is {age} days old; run '{BIN} sync' to refresh")
    })
}

/// One sync pass: no-op when offline, hash-conditional fetch, verify,
/// install. Never returns Err — every failure mode is a reported outcome so
/// sync can run post-scan without ever blocking anything.
pub fn sync(
    store: &CacheStore,
    fetcher: &dyn Fetcher,
    keyset: &Keyset,
    offline: bool,
) -> SyncOutcome {
    if offline {
        return SyncOutcome::Offline;
    }
    match fetcher.fetch(store.current_hash().as_deref()) {
        Ok(Fetched::NotModified) => SyncOutcome::UpToDate,
        Ok(Fetched::New { bytes, sig_b64 }) => store.install(&bytes, &sig_b64, keyset),
        Ok(Fetched::NotPublished { url }) => SyncOutcome::NotPublished { url },
        Err(e) => SyncOutcome::FetchFailed {
            reason: e.to_string(),
        },
    }
}

/// The one wording for [`SyncOutcome::NotPublished`], shared by `sync` output
/// and `doctor --fix`. It must not read as a network failure: the request
/// arrived and the server said there is nothing to fetch.
pub fn not_published_message(url: &str) -> String {
    format!(
        "HTTP 404 from {url}: the server has not published a spec cache, so retrying \
         will not help. Check that the API URL is correct, or ask the server operator to publish \
         one; '{BIN} cache import' installs a spec cache from a file. Continuing on the \
         installed cache, if there is one"
    )
}

/// sha256 hex helper shared by store and fetchers.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha2::Sha256::digest(bytes))
}

/// The agent for one fetch: a 30 s limit on each call, the read of the body
/// included. Two settings hold the behavior that the fetchers were written
/// against, where the ureq 3 default is different:
/// `proxy(None)` because ureq 3 reads the proxy variables from the
/// environment by default, and `max_redirects(5)`, the ureq 2 limit.
/// A 4xx/5xx stays an error (`ureq::Error::StatusCode`).
pub(crate) fn http_agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .proxy(None)
        .max_redirects(5)
        .build()
        .into()
}

/// The detached signature as text. A signature is some tens of bytes, so
/// the limit only stops a server that sends an endless body.
fn read_sig(resp: ureq::http::Response<ureq::Body>) -> anyhow::Result<String> {
    Ok(resp
        .into_body()
        .into_with_config()
        .limit(10 * 1024 * 1024)
        .lossy_utf8(true)
        .read_to_string()?)
}

/// Path of the spec-cache routes on the Revelara API. The version names the
/// cache schema this build reads; the tier fetchers append their suffix.
const SPEC_CACHE_PATH: &str = "/api/v2/scanner/spec-cache";

/// HTTP fetcher against the Revelara API: hash-conditional GET on the
/// artifact, then the detached signature. Org-key auth via bearer token.
pub struct HttpFetcher {
    pub base_url: String,
    pub org_key: String,
}

impl Fetcher for HttpFetcher {
    fn fetch(&self, current_hash: Option<&str>) -> anyhow::Result<Fetched> {
        let url = format!("{}{SPEC_CACHE_PATH}", self.base_url.trim_end_matches('/'));
        let auth = format!("Bearer {}", self.org_key);
        let agent = http_agent();
        let mut req = agent.get(&url).header("Authorization", &auth);
        if let Some(h) = current_hash {
            req = req.header("If-None-Match", format!("\"{h}\""));
        }
        let resp = match req.call() {
            // 304 arrives as Ok, NOT as Err: ureq reserves `Error::StatusCode`
            // for 4xx/5xx. Checking the status here rather than in an Err arm is
            // the whole fix — the Err arm below never fired, so
            // every conditional hit fell through, read an EMPTY body, and then
            // failed signature verification against it. That surfaced to users
            // as "signature does not verify against any pinned key": a
            // tampering message for a healthy cache hit.
            Ok(r) if r.status() == 304 => return Ok(Fetched::NotModified),
            Ok(r) => r,
            // 404 on the artifact means "never published", which a user must
            // be able to tell apart from a dead network.
            Err(ureq::Error::StatusCode(404)) => return Ok(Fetched::NotPublished { url }),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut resp.into_body().into_reader(), &mut bytes)?;
        let sig_b64 = read_sig(
            agent
                .get(format!("{url}.sig"))
                .header("Authorization", &auth)
                .call()?,
        )?;
        Ok(Fetched::New { bytes, sig_b64 })
    }
}

/// Subdirectory under the cache root holding the OSS ruleset tier's store.
/// Sibling of `current/`/`last-good/`/`rejected/`, so the
/// commercial store's layout is untouched and existing installs keep working.
pub const OSS_DIR: &str = "oss";

/// Unauthenticated fetcher for the OSS ruleset tier: the vocabulary-lanes
/// artifact (CDLA-Permissive-2.0, license embedded in the envelope) that the
/// public binary syncs with no account. Same verification discipline as the
/// commercial tier — the keyset does not care who paid.
pub struct OssHttpFetcher {
    pub base_url: String,
}

impl Fetcher for OssHttpFetcher {
    fn fetch(&self, current_hash: Option<&str>) -> anyhow::Result<Fetched> {
        let url = format!(
            "{}{SPEC_CACHE_PATH}/oss",
            self.base_url.trim_end_matches('/')
        );
        let agent = http_agent();
        let mut req = agent.get(&url);
        if let Some(h) = current_hash {
            req = req.header("If-None-Match", format!("\"{h}\""));
        }
        let resp = match req.call() {
            // Same 304-in-the-Ok-arm rule as the commercial fetcher:
            // checking only an Err arm reads an empty body
            // and fails verification with a tampering message.
            Ok(r) if r.status() == 304 => return Ok(Fetched::NotModified),
            Ok(r) => r,
            // 404 on the artifact means "never published", which a user must
            // be able to tell apart from a dead network.
            Err(ureq::Error::StatusCode(404)) => return Ok(Fetched::NotPublished { url }),
            Err(e) => return Err(e.into()),
        };
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut resp.into_body().into_reader(), &mut bytes)?;
        let sig_b64 = read_sig(agent.get(format!("{url}.sig")).call()?)?;
        Ok(Fetched::New { bytes, sig_b64 })
    }
}

/// The two tiers a scan may load. Either may be absent — a
/// no-key install has only the OSS tier, an old install only the commercial
/// one. Both absent is the only fatal state, decided by the caller.
pub struct TieredLoaded {
    pub oss: Option<Loaded>,
    pub commercial: Option<Loaded>,
}

impl TieredLoaded {
    /// Whether any tier loaded.
    pub fn any(&self) -> bool {
        self.oss.is_some() || self.commercial.is_some()
    }

    /// The specs to feed the engine: a base payload plus an optional overlay
    /// the engine merges over it (higher confidence wins). The OSS tier is
    /// the base and the commercial tier the overlay, so a keyed install
    /// layers judgment lanes over the public vocabulary baseline. The
    /// overlay carries only the commercial `apis` and `configs`: every other lane
    /// is the OSS tier's, so an older commercial artifact cannot bring back
    /// entries the OSS tier has since changed or retired. A commercial tier
    /// loaded alone is used whole.
    pub fn spec_texts(&self) -> anyhow::Result<Option<(String, Option<String>)>> {
        match (&self.oss, &self.commercial) {
            (None, None) => Ok(None),
            (Some(o), None) => Ok(Some((serde_json::to_string(&o.envelope.specs)?, None))),
            (None, Some(c)) => Ok(Some((serde_json::to_string(&c.envelope.specs)?, None))),
            (Some(o), Some(c)) => Ok(Some((
                serde_json::to_string(&o.envelope.specs)?,
                Some(serde_json::to_string(&commercial_overlay(
                    &c.envelope.specs,
                ))?),
            ))),
        }
    }

    /// The judgments corpus rides ONLY in the commercial tier — the OSS
    /// artifact is vocabulary and never grades anything.
    pub fn judgments(&self) -> Option<serde_json::Value> {
        self.commercial
            .as_ref()
            .and_then(|c| c.envelope.judgments.clone())
    }
}

/// The spec sections the commercial tier contributes when it overlays the
/// OSS tier: the per-API verdicts and the config bounds.
const COMMERCIAL_OVERLAY_SECTIONS: &[&str] = &["apis", "configs"];

/// The commercial specs cut down to [`COMMERCIAL_OVERLAY_SECTIONS`]. A payload
/// that is not an object yields an empty overlay, which merges as nothing.
fn commercial_overlay(specs: &serde_json::Value) -> serde_json::Value {
    let kept = specs
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| COMMERCIAL_OVERLAY_SECTIONS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    serde_json::Value::Object(kept)
}

/// Which tiers a load may open. A LOAD filter only: sync still installs
/// every tier the credentials allow, so dropping the filter needs no re-sync.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TierFilter {
    /// The OSS baseline plus the commercial overlay when one is installed.
    #[default]
    Both,
    /// The OSS tier alone, exactly what a no-key install loads. The
    /// commercial store is never opened, so it contributes no specs, no
    /// judgments and no staleness or upgrade chatter.
    OssOnly,
    /// The OSS tier alone because no API key is configured. Loads what
    /// `OssOnly` loads: a commercial tier an earlier keyed install cached
    /// stays on disk, unopened. A separate variant so the caller can say why.
    NoKey,
}

impl TierFilter {
    /// Whether this filter opens the commercial store.
    pub fn loads_commercial(self) -> bool {
        self == TierFilter::Both
    }
}

/// Load the tiers `filter` allows, tolerating either store being absent or
/// unloadable. Each present tier is fully verified (signature at load, as
/// always); a tier that fails verification is treated as absent, never as
/// trusted.
pub fn load_tiered(
    commercial: &CacheStore,
    oss: &CacheStore,
    keyset: &Keyset,
    today: &str,
    filter: TierFilter,
) -> TieredLoaded {
    TieredLoaded {
        oss: oss.load(keyset, today).ok(),
        commercial: if filter.loads_commercial() {
            commercial.load(keyset, today).ok()
        } else {
            None
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_the_published_vectors() {
        // FIPS 180-2 vectors. Stored artifact hashes, skills checksums and
        // key fingerprints all go through this helper, so its output must not
        // move when the sha2 crate does.
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn shipped_dev_keyset_parses() {
        // A malformed pinned key would brick every subcommand at startup.
        assert!(Keyset::from_hex(PINNED_KEYSET_HEX).is_ok());
    }

    // --- tiered load ---
    //
    // Tests cannot produce signed artifacts (the pinned keyset has no private
    // half in this repo, by design), so the matrix exercises the layering seam
    // above the stores: TieredLoaded built from constructed envelopes.

    fn loaded_with(specs: serde_json::Value, judgments: Option<serde_json::Value>) -> Loaded {
        Loaded {
            envelope: serde_json::from_value(serde_json::json!({
                "schema": 1,
                "content_version": "2026-08-17.test",
                "specs": specs,
                "judgments": judgments,
            }))
            .expect("test envelope"),
            source: LoadSource::Current,
            artifact_sha256: String::new(),
            upgrade_hint: None,
            staleness_note: None,
        }
    }

    #[test]
    fn tiered_neither_loadable_is_the_only_fatal_state() {
        let t = TieredLoaded {
            oss: None,
            commercial: None,
        };
        assert!(!t.any());
        assert!(t.spec_texts().unwrap().is_none());
    }

    #[test]
    fn tiered_oss_only_scans_on_the_baseline() {
        let t = TieredLoaded {
            oss: Some(loaded_with(serde_json::json!({"server": [1]}), None)),
            commercial: None,
        };
        let (base, overlay) = t.spec_texts().unwrap().unwrap();
        assert!(base.contains("server"));
        assert!(overlay.is_none());
        assert!(t.judgments().is_none());
    }

    #[test]
    fn tiered_commercial_only_keeps_old_installs_working() {
        let t = TieredLoaded {
            oss: None,
            commercial: Some(loaded_with(
                serde_json::json!({"apis": [1]}),
                Some(serde_json::json!([{"api": "x"}])),
            )),
        };
        let (base, overlay) = t.spec_texts().unwrap().unwrap();
        assert!(base.contains("apis"));
        assert!(overlay.is_none());
        assert!(t.judgments().is_some());
    }

    #[test]
    fn tiered_both_layers_commercial_over_oss() {
        let t = TieredLoaded {
            oss: Some(loaded_with(serde_json::json!({"server": [1]}), None)),
            commercial: Some(loaded_with(
                serde_json::json!({"apis": [1]}),
                Some(serde_json::json!([{"api": "x"}])),
            )),
        };
        let (base, overlay) = t.spec_texts().unwrap().unwrap();
        assert!(base.contains("server"), "OSS tier is the base");
        assert!(
            overlay.expect("overlay").contains("apis"),
            "commercial overlays"
        );
        assert!(
            t.judgments().is_some(),
            "judgments come from the commercial tier"
        );
    }

    #[test]
    fn tiered_both_overlay_keeps_only_apis_and_configs() {
        let t = TieredLoaded {
            oss: Some(loaded_with(
                serde_json::json!({"config_keys": [{"key": "open.key"}]}),
                None,
            )),
            commercial: Some(loaded_with(
                serde_json::json!({
                    "apis": [{"type": "Client", "method": "overlay_api"}],
                    "configs": [{"type": "overlay_config"}],
                    "config_keys": [{"key": "retired.key"}],
                    "server": [{"id": "retired_server"}],
                    "emissions": [{"id": "retired_emission"}],
                    "config_frames": [{"id": "retired_config_frame"}],
                    "frames": [{"id": "retired_frame"}],
                    "control_factors": [{"control": "retired_control"}],
                    "misuse_shapes": [{"id": "retired_shape"}],
                }),
                Some(serde_json::json!([{"api": "x"}])),
            )),
        };
        let (base, overlay) = t.spec_texts().unwrap().unwrap();
        let overlay = overlay.expect("overlay");
        assert!(base.contains("open.key"), "OSS tier is the base");
        assert!(overlay.contains("overlay_api"), "apis overlay");
        assert!(overlay.contains("overlay_config"), "configs overlay");
        for dropped in [
            "config_keys",
            "retired.key",
            "server",
            "emissions",
            "frames",
            "control_factors",
            "misuse_shapes",
        ] {
            assert!(!overlay.contains(dropped), "overlay carries {dropped}");
        }
        assert!(t.judgments().is_some(), "judgments are unchanged");
    }

    #[test]
    fn tiered_commercial_only_is_used_whole() {
        let t = TieredLoaded {
            oss: None,
            commercial: Some(loaded_with(
                serde_json::json!({"apis": [1], "config_keys": [{"key": "c.key"}]}),
                None,
            )),
        };
        let (base, _) = t.spec_texts().unwrap().unwrap();
        assert!(base.contains("c.key"), "no OSS tier: commercial is whole");
    }
}
