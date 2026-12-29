//! Incremental scan: a persistent per-repo packet index keyed by content
//! hash, so a warm pre-commit scan re-retrieves only what actually changed.
//! A file's own hash does not prove its packets current: they also hold facts
//! from other files (a client built elsewhere, a caller elsewhere). See
//! [`tree_fingerprint`].
//!
//! Two invariants shape this crate:
//!
//! * **A site key is not a file:line.** One location can resolve to several
//!   sites (different client types) carrying different verdicts, so the index
//!   keys sites by (path, line, client_type, method). Keying on file:line
//!   silently drops one of a colliding pair.
//! * **A scan never blocks a commit.** The wall budget fails OPEN by default:
//!   when time runs out the scan degrades to what it has and says so.
//!   `--strict` inverts that for CI, where a partial answer is worse than a
//!   failed job.

use anyhow::Context;
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata};
use rvl_core::ConfigFact;
use rvl_core::Site;
use rvl_core::BIN;
use rvl_core::PACKET_SCHEMA;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// blake3 of a file's contents, hex-encoded.
pub fn hash_file(path: &Path) -> anyhow::Result<String> {
    let bytes = std::fs::read(path).with_context(|| format!("hashing {}", path.display()))?;
    Ok(hash_bytes(&bytes))
}

/// blake3 of bytes, hex-encoded.
pub fn hash_bytes(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// One hash over the metadata of every file the repository walk sees, sorted
/// by path: its length and modification time (and on Unix its change time).
/// No content is read, so it is cheap on a large tree. Any edit, addition or
/// removal changes it. Directories in `skip` (rvl's own index and caches,
/// which a pass writes to) are left out, or every pass would change it.
pub fn tree_fingerprint(root: &Path, skip: &[&Path]) -> String {
    let root = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let skip: Vec<PathBuf> = skip.iter().filter_map(|d| d.canonicalize().ok()).collect();
    let mut files: Vec<PathBuf> = rvl_core::walk::walker(&root)
        .prune(move |d| skip.iter().any(|s| s == d))
        .files()
        .collect();
    files.sort();
    let mut h = blake3::Hasher::new();
    for f in &files {
        h.update(f.as_os_str().as_encoded_bytes());
        h.update(&[0]);
        let Ok(m) = std::fs::symlink_metadata(f) else {
            h.update(b"?");
            continue;
        };
        let mtime = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok());
        h.update(format!("{} {:?}", m.len(), mtime).as_bytes());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            h.update(format!(" {} {}", m.ctime(), m.ctime_nsec()).as_bytes());
        }
        h.update(&[0]);
    }
    h.finalize().to_hex().to_string()
}

/// Stable identity for one retrieved site. A location alone is ambiguous:
/// the same file:line can yield several sites with different client types.
pub fn site_key(site: &Site) -> String {
    format!(
        "{}:{}:{}:{}",
        site.file_path, site.line_number, site.client_type, site.method
    )
}

/// What a warm pre-commit pass decided to do.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReloadPlan {
    /// Files whose content hash matches an index entry written under the
    /// current packet contract, with the rest of the repository as it was
    /// then (see [`tree_fingerprint`]): packets are reused.
    pub unchanged: Vec<PathBuf>,
    /// Files that must be re-retrieved (changed, new, never indexed,
    /// indexed under another packet contract version, or indexed before
    /// another file changed).
    pub changed: Vec<PathBuf>,
}

/// Retrieval of packets for changed files. Implemented by the per-language
/// helper binaries; the in-memory fake in tests keeps
/// this crate honest until they exist.
pub trait Retriever {
    fn retrieve(&self, paths: &[PathBuf]) -> anyhow::Result<Vec<Site>>;
}

/// The persistent index: path -> (content hash, packets retrieved from it).
pub struct PacketIndex {
    db: redb::Database,
    rebuilt_from_old_format: bool,
    /// The [`tree_fingerprint`] of this pass, stored on each entry it writes.
    tree: Option<String>,
}

/// path -> JSON {hash, packet_schema, sites}. One table keeps the store
/// trivially forward-compatible: a schema change is a new value shape, not a
/// migration. The value shape decoding is not the same as the packets being
/// current, which is what `Entry::packet_schema` is for.
const ENTRIES: redb::TableDefinition<&str, &str> = redb::TableDefinition::new("entries");

/// The stored format, under [`FORMAT_KEY`]. An index with entries and any
/// other stamp, or none, is from an older rvl: it is rebuilt empty, as an
/// index in an older redb format is, and never read.
const META: redb::TableDefinition<&str, u32> = redb::TableDefinition::new("meta");
const FORMAT_KEY: &str = "format";

/// The version of the entry shape. 2: each entry holds its file's
/// construction facts.
const INDEX_FORMAT: u32 = 2;

#[derive(serde::Serialize, serde::Deserialize)]
struct Entry {
    hash: String,
    /// The packet contract version ([`PACKET_SCHEMA`]) the sites were
    /// retrieved under. The content hash only says the file has not changed;
    /// an entry written before a packet field existed would otherwise serve
    /// sites without it until the file is next edited. Any other version,
    /// older or newer, is a miss. Defaults to 0, older than
    /// every real version, so an entry written before the stamp is a miss
    /// too.
    ///
    /// The stamp is only as good as the constant: a field added to the
    /// contract WITHOUT a version bump is not noticed here.
    #[serde(default)]
    packet_schema: u32,
    /// The helper declined to read this file as test material.
    /// Indistinguishable from scanned-with-zero-packets without the flag,
    /// and a warm scan needs the distinction to report the repository-wide
    /// skip count from reused entries. Defaults to false so an entry written
    /// before the flag existed still decodes.
    #[serde(default)]
    test_skipped: bool,
    /// The helper parsed this file only partly: `sites` holds what did
    /// resolve, and is a floor. `Some(false)` is a parse the helper did not
    /// report as incomplete. `None` on an entry written before the flag
    /// existed, which is "unknown", not "complete".
    #[serde(default)]
    parse_incomplete: Option<bool>,
    sites: Vec<Site>,
    /// The files this entry's packets also depend on, as (index key, content
    /// hash at indexing time): for a C/C++ translation unit, the headers it
    /// includes. The entry is reusable only while every one still hashes the
    /// same. `None` on an entry written before dependencies were recorded,
    /// which is "unknown", not "none".
    #[serde(default)]
    deps: Option<Vec<(String, String)>>,
    /// The [`tree_fingerprint`] of the pass that wrote this entry. Outside
    /// C/C++, whose entries name their dependencies in `deps`, the entry is
    /// reusable only under the same fingerprint. `None` on an entry written
    /// without one, or before it was recorded, which is always a miss.
    #[serde(default)]
    tree: Option<String>,
    /// The construction facts the helper reported in this file, one per
    /// construction, as `RepoConfig::construction_sites` holds them.
    constructions: Vec<ConfigFact>,
}

/// Content hashes of dependency files, memoized for one pass. Many
/// translation units share the same headers; each is hashed once. `None` is
/// an unreadable file, which never matches a recorded hash.
type DepHashes = std::collections::HashMap<String, Option<String>>;

impl Entry {
    /// Is this the entry for the file's content at `hash`, written under the
    /// packet contract version this build reads?
    fn current_at(&self, hash: &str) -> bool {
        self.hash == hash && self.packet_schema == PACKET_SCHEMA
    }

    /// Does every recorded dependency still hash as it did at indexing time?
    /// A missing or unreadable dependency is stale: fail toward doing the work.
    fn deps_fresh(&self, memo: &mut DepHashes) -> bool {
        self.deps.iter().flatten().all(|(path, recorded)| {
            memo.entry(path.clone())
                .or_insert_with(|| hash_file(Path::new(path)).ok())
                .as_deref()
                == Some(recorded.as_str())
        })
    }
}

/// How long [`PacketIndex::open`] waits for a busy index before giving up.
/// Deliberately short: an interactive command should report a busy index
/// promptly rather than look like it hung.
pub const DEFAULT_OPEN_TIMEOUT: Duration = Duration::from_secs(2);

/// The index could not be acquired because another rvl process holds
/// redb's exclusive lock.
///
/// redb permits exactly one process to have the database open, so this is a
/// normal, transient condition (a scan, a status check, a background warm),
/// not a corrupt index. It is its own error type so callers can
/// `downcast_ref` and say "busy" instead of reporting a broken database.
#[derive(Debug)]
pub struct IndexBusy {
    pub path: PathBuf,
    pub waited: Duration,
}

impl std::fmt::Display for IndexBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "index busy: another {BIN} process holds {} (waited {:.1}s)",
            self.path.display(),
            self.waited.as_secs_f32()
        )
    }
}

impl std::error::Error for IndexBusy {}

impl PacketIndex {
    /// Open (creating if needed) the index at `path`, waiting briefly for a
    /// concurrent holder to finish. See [`PacketIndex::open_with_timeout`].
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        Self::open_with_timeout(path, DEFAULT_OPEN_TIMEOUT)
    }

    /// Open (creating if needed) the index at `path`, waiting up to
    /// `timeout` for another process to release redb's exclusive lock.
    ///
    /// Waiting matters most for the background warm: it is a batch job with
    /// nobody watching, and failing instantly because a status check held
    /// the lock for a few milliseconds throws away the whole reindex.
    ///
    /// Only another process at work is retried: its lock, or the index
    /// directory briefly missing or in the way while that process creates,
    /// replaces or clears it (see `is_contended`). Either still there at
    /// the timeout is [`IndexBusy`]. Any other storage error will not resolve
    /// itself, and retrying one for a minute only delays the report.
    ///
    /// An index in an older on-disk format (one written by redb 2, which
    /// redb 4 refuses to open), or in an older stored format (see
    /// `INDEX_FORMAT`), is deleted and created afresh. The index is a
    /// content-hash cache, so nothing is lost but warmth, and the next scan
    /// refills it. The rebuild is recorded, never silent: see
    /// [`PacketIndex::rebuilt_from_old_format`].
    pub fn open_with_timeout(path: &Path, timeout: Duration) -> anyhow::Result<Self> {
        let started = Instant::now();
        let mut backoff = Duration::from_millis(25);
        let mut rebuilt_from_old_format = false;
        let db = loop {
            // Made again on every attempt: another process may be creating,
            // replacing or clearing the directory while this one opens it.
            if let Some(parent) = path.parent() {
                if let Err(e) = std::fs::create_dir_all(parent) {
                    if !is_setup_race(&e) {
                        return Err(anyhow::Error::new(e)).with_context(|| {
                            format!("creating packet index directory {}", parent.display())
                        });
                    }
                }
            }
            let dir_before = path.parent().and_then(dir_identity);
            match redb::Database::create(path)
                .map_err(redb::Error::from)
                .and_then(with_table)
            {
                Ok(Some(db)) => break db,
                // Another process clearing the directory never takes away
                // the right to write in it, so this is the directory as it
                // stays: waiting would only delay the report.
                Err(redb::Error::Io(e)) if is_not_writable(&e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("creating packet index at {}", path.display()))
                }
                // A cleared directory fails an open with whatever the
                // platform reports for a file unlinked under it (macOS can
                // say "Invalid argument"), so the directory is asked, not
                // the error.
                Err(e) if is_contended(&e) || dir_moved(path, dir_before) => {
                    if started.elapsed() + backoff >= timeout {
                        return Err(anyhow::Error::new(IndexBusy {
                            path: path.to_path_buf(),
                            waited: started.elapsed(),
                        }));
                    }
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(250));
                }
                // Once only: a second refusal after the delete is a real
                // fault, and looping on it would never end.
                Ok(None) | Err(redb::Error::UpgradeRequired(_)) if !rebuilt_from_old_format => {
                    match std::fs::remove_file(path) {
                        // Another process got there first: the file is gone
                        // either way.
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(anyhow::Error::new(e)).with_context(|| {
                                format!("removing old-format packet index at {}", path.display())
                            });
                        }
                        _ => {}
                    }
                    rebuilt_from_old_format = true;
                }
                Ok(None) => anyhow::bail!(
                    "the packet index at {} is in an older stored format after its rebuild",
                    path.display()
                ),
                Err(e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("opening packet index at {}", path.display()))
                }
            }
        };
        Ok(Self {
            db,
            rebuilt_from_old_format,
            tree: None,
        })
    }

    /// An empty index that lives in memory and is gone when dropped. For a
    /// pass that cannot have the real one: it reuses nothing, so every file
    /// is retrieved, and what it records is never written to disk.
    pub fn in_memory() -> anyhow::Result<Self> {
        let db =
            redb::Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        Ok(Self {
            db: with_table(db)?.context("a new index holds no entries in an older format")?,
            rebuilt_from_old_format: false,
            tree: None,
        })
    }

    /// Stamp every entry this index writes with `tree`, and reuse only
    /// entries stamped with it. See [`tree_fingerprint`].
    pub fn with_tree(mut self, tree: String) -> Self {
        self.tree = Some(tree);
        self
    }

    /// Record the packets retrieved from `file` at content hash `hash`.
    pub fn put(&self, file: &Path, hash: &str, sites: &[Site]) -> anyhow::Result<()> {
        self.put_with_deps(file, hash, sites, &[], &[])
    }

    /// Record the packets retrieved from `file` at content hash `hash`,
    /// together with the files those packets also depend on (`deps`, hashed
    /// here as they are now). A later change to any of them makes the entry
    /// stale. A dependency that cannot be read is recorded with a hash
    /// nothing matches, so the entry is re-retrieved on the next pass.
    /// `constructions` are the construction facts located in `file`; they
    /// replace the ones stored before.
    pub fn put_with_deps(
        &self,
        file: &Path,
        hash: &str,
        sites: &[Site],
        deps: &[PathBuf],
        constructions: &[ConfigFact],
    ) -> anyhow::Result<()> {
        self.put_parsed(file, hash, sites, deps, constructions, false)
    }

    /// [`PacketIndex::put_with_deps`], for a file the helper parsed only
    /// partly. Reused on the next pass like any entry, with the packets that
    /// did resolve, but counted as an incomplete parse rather than as a
    /// clean one.
    pub fn put_incomplete_with_deps(
        &self,
        file: &Path,
        hash: &str,
        sites: &[Site],
        deps: &[PathBuf],
        constructions: &[ConfigFact],
    ) -> anyhow::Result<()> {
        self.put_parsed(file, hash, sites, deps, constructions, true)
    }

    fn put_parsed(
        &self,
        file: &Path,
        hash: &str,
        sites: &[Site],
        deps: &[PathBuf],
        constructions: &[ConfigFact],
        parse_incomplete: bool,
    ) -> anyhow::Result<()> {
        let deps = deps
            .iter()
            .map(|d| (key_of(d), hash_file(d).unwrap_or_default()))
            .collect();
        self.put_entry(
            file,
            Entry {
                hash: hash.to_string(),
                packet_schema: PACKET_SCHEMA,
                test_skipped: false,
                parse_incomplete: Some(parse_incomplete),
                sites: sites.to_vec(),
                deps: Some(deps),
                tree: self.tree.clone(),
                constructions: constructions.to_vec(),
            },
        )
    }

    /// Record that the helper declined to read `file` (test material) at
    /// content hash `hash`. Reused on the next pass like any entry, carrying
    /// no packets, but counted as a skip rather than as a scan.
    pub fn put_test_skipped(&self, file: &Path, hash: &str) -> anyhow::Result<()> {
        self.put_entry(
            file,
            Entry {
                hash: hash.to_string(),
                packet_schema: PACKET_SCHEMA,
                test_skipped: true,
                parse_incomplete: Some(false),
                sites: Vec::new(),
                deps: Some(Vec::new()),
                tree: self.tree.clone(),
                constructions: Vec::new(),
            },
        )
    }

    fn put_entry(&self, file: &Path, entry: Entry) -> anyhow::Result<()> {
        let encoded = serde_json::to_string(&entry)?;
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(ENTRIES)?;
            table.insert(key_of(file).as_str(), encoded.as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Drop what the index holds for `file`, which is gone from the tree.
    pub fn remove(&self, file: &Path) -> anyhow::Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut table = tx.open_table(ENTRIES)?;
            table.remove(key_of(file).as_str())?;
        }
        tx.commit()?;
        Ok(())
    }

    fn entry(&self, file: &Path) -> anyhow::Result<Option<Entry>> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(ENTRIES)?;
        let Some(raw) = table.get(key_of(file).as_str())? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(raw.value())?))
    }

    /// Packets stored for `file`, if the stored hash matches `hash` and the
    /// entry was written under the current packet contract.
    pub fn get(&self, file: &Path, hash: &str) -> anyhow::Result<Option<Vec<Site>>> {
        Ok(self.lookup(file, hash)?.map(|e| e.sites))
    }

    /// What the index holds for `file` at `hash`: its packets and whether it
    /// was skipped as test material rather than scanned. `None` when the
    /// stored hash differs, a recorded dependency has changed since, or the
    /// entry was written under another packet contract version, so the
    /// caller re-retrieves the file and overwrites the entry. It does not
    /// compare the repository fingerprint, which depends on the language:
    /// [`PacketIndex::plan_reload_with`] does.
    pub fn lookup(&self, file: &Path, hash: &str) -> anyhow::Result<Option<Indexed>> {
        Ok(self
            .entry(file)?
            .filter(|e| e.current_at(hash) && e.deps_fresh(&mut DepHashes::new()))
            .map(Indexed::from))
    }

    /// What the index holds for a file [`PacketIndex::plan_reload`] has just
    /// declared unchanged at `hash`. Unlike [`PacketIndex::lookup`] it does
    /// not hash the dependencies again: the plan did, a moment ago, and on a
    /// header-heavy repo that second pass is the cost of the whole scan.
    pub fn planned(&self, file: &Path, hash: &str) -> anyhow::Result<Option<Indexed>> {
        Ok(self
            .entry(file)?
            .filter(|e| e.current_at(hash))
            .map(Indexed::from))
    }

    /// The indexed files that recorded `dep` as a dependency, sorted: for a
    /// header, the translation units that include it.
    pub fn dependents(&self, dep: &Path) -> anyhow::Result<Vec<PathBuf>> {
        let want = key_of(dep);
        let tx = self.db.begin_read()?;
        let table = tx.open_table(ENTRIES)?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (key, raw) = row?;
            // An entry this build cannot decode has no dependencies to name.
            let Ok(entry) = serde_json::from_str::<Entry>(raw.value()) else {
                continue;
            };
            if entry.deps.iter().flatten().any(|(path, _)| *path == want) {
                out.push(PathBuf::from(key.value()));
            }
        }
        out.sort();
        Ok(out)
    }

    /// True when opening found an index in an older on-disk format and
    /// replaced it with an empty one. Callers report it, so that a cold
    /// scan after an upgrade has a stated cause.
    pub fn rebuilt_from_old_format(&self) -> bool {
        self.rebuilt_from_old_format
    }

    /// Number of indexed files.
    pub fn len(&self) -> anyhow::Result<usize> {
        let tx = self.db.begin_read()?;
        let table = tx.open_table(ENTRIES)?;
        Ok(table.len()? as usize)
    }

    pub fn is_empty(&self) -> anyhow::Result<bool> {
        Ok(self.len()? == 0)
    }

    /// Hash-gate the candidate files: split into reusable and must-retrieve.
    /// Unreadable files count as changed (fail toward doing the work), and so
    /// does every file once the repository fingerprint has moved.
    pub fn plan_reload(&self, files: &[PathBuf]) -> ReloadPlan {
        self.plan_reload_with(files, |_| false)
    }

    /// [`PacketIndex::plan_reload`], for callers with files whose packets
    /// depend on other files. Where `needs_deps` says so (a C/C++ source,
    /// whose packets change with its headers), an entry written before
    /// dependencies were recorded counts as changed: nothing says which
    /// headers it saw, so it is retrieved again, once. The same holds for an
    /// entry written before the incomplete-parse flag: nothing says whether
    /// its packets are the whole answer. Every other file is reusable only
    /// under this index's repository fingerprint: its packets hold facts from
    /// files nothing records.
    pub fn plan_reload_with(
        &self,
        files: &[PathBuf],
        needs_deps: impl Fn(&Path) -> bool,
    ) -> ReloadPlan {
        let mut plan = ReloadPlan::default();
        let mut memo = DepHashes::new();
        for f in files {
            let reusable = match hash_file(f) {
                Ok(h) => self
                    .entry(f)
                    .ok()
                    .flatten()
                    .filter(|e| e.current_at(&h) && e.deps_fresh(&mut memo))
                    .is_some_and(|e| match needs_deps(f) {
                        true => e.deps.is_some() && e.parse_incomplete.is_some(),
                        false => e.tree.is_some() && e.tree == self.tree,
                    }),
                Err(_) => false,
            };
            if reusable {
                plan.unchanged.push(f.clone());
            } else {
                plan.changed.push(f.clone());
            }
        }
        plan
    }
}

/// One indexed file, as [`PacketIndex::lookup`] returns it.
#[derive(Debug, Clone)]
pub struct Indexed {
    pub sites: Vec<Site>,
    /// The helper declined to read the file as test material; `sites` is
    /// empty because nothing was retrieved, not because nothing was found.
    pub test_skipped: bool,
    /// The helper parsed the file only partly; `sites` is a floor. False for
    /// an entry that does not say.
    pub parse_incomplete: bool,
    /// The construction facts located in the file.
    pub constructions: Vec<ConfigFact>,
}

impl From<Entry> for Indexed {
    fn from(e: Entry) -> Self {
        Indexed {
            sites: e.sites,
            test_skipped: e.test_skipped,
            parse_incomplete: e.parse_incomplete.unwrap_or(false),
            constructions: e.constructions,
        }
    }
}

/// Materialize the tables so reads on a fresh index do not error, and stamp
/// the stored format. `None` for an index with entries in another stored
/// format, left as it is for the caller to rebuild.
fn with_table(db: redb::Database) -> Result<Option<redb::Database>, redb::Error> {
    let tx = db.begin_write()?;
    {
        let entries = tx.open_table(ENTRIES)?;
        let mut meta = tx.open_table(META)?;
        let format = meta.get(FORMAT_KEY)?.map(|v| v.value());
        if format != Some(INDEX_FORMAT) {
            if !entries.is_empty()? {
                return Ok(None);
            }
            meta.insert(FORMAT_KEY, INDEX_FORMAT)?;
        }
    }
    tx.commit()?;
    Ok(Some(db))
}

/// Is this open failure another process at work on the index rather than a
/// fault in it? Either it holds redb's lock, or it is creating, replacing or
/// clearing the index directory at this moment, so the file or its directory
/// is briefly missing or in the way. Both pass, so both are waited out.
fn is_contended(e: &redb::Error) -> bool {
    match e {
        redb::Error::DatabaseAlreadyOpen => true,
        redb::Error::Io(io) => is_setup_race(io),
        _ => false,
    }
}

/// Did another process clear or replace the index directory during an open
/// that started with the directory at `before`? Then the open's error says
/// nothing about the index, and the next attempt meets the directory as it
/// is now. The identity alone can miss it: a directory removed and made
/// again may get the same inode back, so a missing index file counts too.
fn dir_moved(path: &Path, before: Option<DirIdentity>) -> bool {
    !path.exists() || path.parent().and_then(dir_identity) != before
}

#[cfg(unix)]
type DirIdentity = (u64, u64);
#[cfg(not(unix))]
type DirIdentity = ();

/// The identity of the directory at `dir`, which a remove and recreate
/// changes though the path stays the same. `None` when it is not there.
#[cfg(unix)]
fn dir_identity(dir: &Path) -> Option<DirIdentity> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(dir).ok().map(|m| (m.dev(), m.ino()))
}

/// Without a stable file identity only absence is seen.
#[cfg(not(unix))]
fn dir_identity(dir: &Path) -> Option<DirIdentity> {
    dir.exists().then_some(())
}

/// The errors of a directory the index cannot be written to, which no other
/// process at work on the index causes.
fn is_not_writable(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
    )
}

/// The errors a directory gives while another process creates, replaces or
/// clears it.
fn is_setup_race(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::NotFound | ErrorKind::AlreadyExists | ErrorKind::DirectoryNotEmpty
    )
}

/// Index key for a path. Absolute where possible so the same file is not
/// indexed twice under different relative spellings. A file that is gone
/// keys by its directory's absolute path, so it can still be removed.
fn key_of(file: &Path) -> String {
    std::fs::canonicalize(file)
        .or_else(|e| match (file.parent(), file.file_name()) {
            (Some(dir), Some(name)) => std::fs::canonicalize(dir).map(|d| d.join(name)),
            _ => Err(e),
        })
        .unwrap_or_else(|_| file.to_path_buf())
        .to_string_lossy()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An entry from before dependencies were recorded decodes and is
    /// reusable at its hash, except for a file whose packets depend on
    /// other files: nothing says which, so it is planned as changed. `put`
    /// records "none", which is a known answer.
    #[test]
    fn a_pre_dependency_entry_is_replanned_only_where_dependencies_matter() {
        let dir = tempfile::tempdir().unwrap();
        let idx = PacketIndex::open(&dir.path().join("i.redb"))
            .unwrap()
            .with_tree("t".into());
        let tu = dir.path().join("main.c");
        std::fs::write(&tu, "x\n").unwrap();
        let h = hash_file(&tu).unwrap();
        let files = std::slice::from_ref(&tu);

        // Stamped with the current packet contract and the index's tree: an
        // entry without either is a miss on that ground alone, which is not
        // what this test is about.
        let legacy: Entry = serde_json::from_str(&format!(
            r#"{{"hash":"{h}","packet_schema":{PACKET_SCHEMA},"sites":[],"tree":"t","constructions":[]}}"#
        ))
        .unwrap();
        idx.put_entry(&tu, legacy).unwrap();
        assert!(idx.lookup(&tu, &h).unwrap().is_some());
        assert_eq!(idx.plan_reload(files).unchanged, vec![tu.clone()]);
        assert_eq!(
            idx.plan_reload_with(files, |_| true).changed,
            vec![tu.clone()]
        );

        idx.put(&tu, &h, &[]).unwrap();
        assert_eq!(
            idx.plan_reload_with(files, |_| true).unchanged,
            vec![tu.clone()]
        );
    }

    /// Another process clearing and recreating the index directory while
    /// this one opens it: every open ends with the index or with
    /// `IndexBusy`, never with the directory's own error.
    #[test]
    fn an_index_directory_cleared_mid_open_is_waited_out_never_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let index_dir = dir.path().join("index");
        let path = index_dir.join("packets.redb");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let churn = {
            let (stop, index_dir) = (std::sync::Arc::clone(&stop), index_dir.clone());
            std::thread::spawn(move || {
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = std::fs::remove_dir_all(&index_dir);
                    let _ = std::fs::create_dir_all(&index_dir);
                }
            })
        };
        let mut failures = Vec::new();
        for _ in 0..100 {
            if let Err(e) = PacketIndex::open_with_timeout(&path, Duration::from_secs(2)) {
                if e.downcast_ref::<IndexBusy>().is_none() {
                    failures.push(format!("{e:#}"));
                }
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        churn.join().unwrap();
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A directory removed and made again under the same path is a moved
    /// directory, whatever error the open saw; one left alone is not.
    #[cfg(unix)]
    #[test]
    fn a_directory_recreated_under_the_same_path_counts_as_moved() {
        let dir = tempfile::tempdir().unwrap();
        let index_dir = dir.path().join("index");
        let path = index_dir.join("packets.redb");
        std::fs::create_dir_all(&index_dir).unwrap();
        std::fs::write(&path, b"").unwrap();
        // Held so the recreated directory cannot reuse its inode.
        let _old = std::fs::File::open(&index_dir).unwrap();
        let before = dir_identity(&index_dir);
        assert!(!dir_moved(&path, before));

        std::fs::remove_dir_all(&index_dir).unwrap();
        std::fs::create_dir_all(&index_dir).unwrap();
        std::fs::write(&path, b"").unwrap();
        assert!(dir_moved(&path, before));

        std::fs::remove_file(&path).unwrap();
        assert!(dir_moved(&path, dir_identity(&index_dir)));

        std::fs::remove_dir_all(&index_dir).unwrap();
        assert!(dir_moved(&path, before));
    }

    /// An index directory nobody else touches, where the index cannot be
    /// created, is that error at once: not `IndexBusy` after the timeout.
    #[cfg(unix)]
    #[test]
    fn a_read_only_index_directory_is_an_error_not_a_busy_index() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let index_dir = dir.path().join("index");
        std::fs::create_dir_all(&index_dir).unwrap();
        std::fs::set_permissions(&index_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        // Root writes through a read-only mode, so there is no error to see.
        if std::fs::write(index_dir.join("probe"), b"").is_ok() {
            return;
        }
        let timeout = Duration::from_secs(5);
        let started = Instant::now();
        let opened = PacketIndex::open_with_timeout(&index_dir.join("packets.redb"), timeout);
        let waited = started.elapsed();
        std::fs::set_permissions(&index_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let e = opened
            .err()
            .expect("a read-only directory cannot hold a new index");
        assert!(e.downcast_ref::<IndexBusy>().is_none(), "{e:#}");
        assert!(waited < timeout / 2, "waited {waited:?} before: {e:#}");
    }

    /// The fingerprint moves with any edit, addition or removal, and not with
    /// a write under a skipped directory.
    #[test]
    fn the_tree_fingerprint_moves_with_any_file_but_a_skipped_one() {
        let dir = tempfile::tempdir().unwrap();
        let (root, index) = (dir.path(), dir.path().join("index"));
        std::fs::create_dir_all(&index).unwrap();
        std::fs::write(root.join("a.go"), "package a\n").unwrap();
        let fp = || tree_fingerprint(root, &[&index]);
        let first = fp();
        assert_eq!(fp(), first);
        std::fs::write(index.join("packets.redb"), "x").unwrap();
        assert_eq!(fp(), first, "a skipped directory is not the repository");
        std::fs::write(root.join("notes.txt"), "n\n").unwrap();
        let added = fp();
        assert_ne!(added, first);
        std::fs::write(root.join("notes.txt"), "longer\n").unwrap();
        assert_ne!(fp(), added);
        std::fs::remove_file(root.join("notes.txt")).unwrap();
        assert_ne!(fp(), added);
    }

    /// The in-memory index reuses nothing and leaves nothing on disk.
    #[test]
    fn the_in_memory_index_starts_empty_and_writes_nowhere() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("main.go");
        std::fs::write(&f, "package main\n").unwrap();
        let h = hash_file(&f).unwrap();
        let files = std::slice::from_ref(&f);

        let idx = PacketIndex::in_memory().unwrap();
        assert!(idx.is_empty().unwrap());
        assert_eq!(idx.plan_reload(files).changed, vec![f.clone()]);
        idx.put(&f, &h, &[]).unwrap();
        drop(idx);

        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1, "only the source file is on disk");
        assert_eq!(
            PacketIndex::in_memory().unwrap().plan_reload(files).changed,
            vec![f.clone()]
        );
    }
}
