//! The automated-backup facts of the databases a repository deploys.
//!
//! Whether a database is backed up is rarely decided by its own file: a
//! CloudNativePG `Cluster` is backed up by a `ScheduledBackup`, an overlay
//! that adds a backup stanza, or a dump job that reads its `-app` secret,
//! any of which may live elsewhere in the repository; a database run as a
//! plain `StatefulSet` is backed up by whatever tool the repository runs
//! beside it. So this module reads the whole repository once, after the
//! format retrievers, and emits one fact per database, each decided by a
//! single expectation (`true` is backed up):
//!
//!   * `cnpg` `cluster.backup.in-repository` (a Cluster that defines its
//!     storage or instances): undecided, with the file in the reason, when
//!     the Cluster or another definition of the same name has a backup
//!     stanza or a plugin, a `ScheduledBackup` names it, or a YAML, shell,
//!     Terraform, template or JSON file outside a non-production path
//!     mentions a backup tool and the Cluster's name (or one of the services
//!     and secrets CNPG derives from it): each configures or mentions a
//!     backup and does not show that one runs; else `false`. Never `true`.
//!   * `cnpg` `cluster.backup.schedule-active` (a Cluster with a backup
//!     method): `false` when every `ScheduledBackup` that names it is
//!     suspended, `true` when one is not.
//!   * `terraform` `resource.aws_db_instance.automated-backups`: `false` for
//!     a `backup_retention_period` of `0`, authored or left to the
//!     provider's default of `0`; `true` for a positive literal.
//!   * `terraform` `resource.google_sql_database_instance.automated-backups`:
//!     `false` when `settings` has no `backup_configuration` block or one
//!     with `enabled = false`; `true` with `enabled = true`.
//!   * `kubernetes` `workload.database.backup-tool` (a StatefulSet running a
//!     database image on a persistent volume): undecided, with the file in
//!     the reason, when a file of the repository names a backup tool, which
//!     does not show that a backup runs; else `false`. Never `true`.
//!
//! A fact a spec must not judge is carried [`crate::UNDECIDED_PREFIX`] and
//! the reason: a unit under a non-production, vendored or deliberately
//! broken path or in such a repository, a kustomize patch fragment, a unit
//! whose name marks it as a restore, clone, replica or migration copy, a
//! manifest a test source of its tree loads, a Kubernetes unit beside a
//! local-cluster config or on a local build tag, a CNPG replica,
//! hibernated or scaled-to-zero Cluster, and a Terraform resource outside a
//! root module, created with `count = 0`, or restored from a snapshot or
//! another instance.
//!
//! Only the answers leave this module: file text, image names and the files
//! that mention a backup are read here and dropped.

use crate::non_production as np;
use crate::terraform::{self as tf, Item};
use crate::{ConfigPacket, ProvenanceStep, Resolution, Retrieved};
use serde::Deserialize as _;
use serde_yaml::Value;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Whether anything in the repository backs a CNPG Cluster up.
const CNPG_COVERED_KEY: &str = "cluster.backup.in-repository";

/// Whether a CNPG Cluster's scheduled backups run.
const CNPG_SCHEDULE_KEY: &str = "cluster.backup.schedule-active";

/// Whether an RDS instance keeps automated backups.
const RDS_KEY: &str = "resource.aws_db_instance.automated-backups";

/// Whether a Cloud SQL instance takes automated backups.
const CLOUD_SQL_KEY: &str = "resource.google_sql_database_instance.automated-backups";

/// Whether the repository of a database StatefulSet runs a backup tool.
const STATEFULSET_KEY: &str = "workload.database.backup-tool";

/// Path and name tokens that mark a database as not deployed to
/// production, on top of [`np::path_token`]: retired trees, staging and
/// local-cluster or compose setups, and the deliberately insecure,
/// chaos-test, static-analysis rule and load-test inputs that declare a
/// database only to break it.
const NON_PRODUCTION_TOKENS: &[&str] = &[
    "archive",
    "archived",
    "deprecated",
    "disabled",
    "unused",
    "obsolete",
    "attic",
    "old",
    "legacy",
    "staging",
    "stage",
    "stg",
    "preview",
    "k3d",
    "compose",
    "misconfiguration",
    "misconfig",
    "vulnerable",
    "insecure",
    "goof",
    "chaos",
    "rules",
    "loadtest",
    "bench",
    "benchmark",
];

/// Repository-name tokens, on top of [`np::root_token`], of a repository
/// that holds deliberately broken or chaos-test databases, or the test
/// inputs of static-analysis rules.
pub(crate) const REPOSITORY_TOKENS: &[&str] = &[
    "chaos",
    "misconfiguration",
    "misconfig",
    "vulnerable",
    "insecure",
    "goof",
    "rules",
];

/// Name tokens of a database that copies another one: its backups are the
/// source's concern, or it is short-lived.
const COPY_TOKENS: &[&str] = &[
    "restore",
    "restored",
    "recovery",
    "recover",
    "clone",
    "replica",
    "migration",
    "migrate",
];

/// First path segments of trees other projects own.
const VENDORED_DIRS: &[&str] = &["vendor", "third_party", "node_modules"];

/// A directory segment of kustomize fragments that [`np::patch_fragment`]
/// does not name.
const PATCH_DIR: &str = "patch";

/// Image tag prefixes of a locally built image.
const LOCAL_TAG_PREFIXES: &[&str] = &["local", "dev", "test", "snapshot"];

/// File-stem tokens of a local-cluster config.
const LOCAL_CLUSTER_STEM_TOKENS: &[&str] = &["kind", "k3d"];

/// The API group prefix of a local-cluster config object.
const LOCAL_CLUSTER_API: &str = "kind.x-k8s.io/";

/// Words of a file that backs a CNPG Cluster up, lower-cased.
const CNPG_BACKUP_WORDS: &[&str] = &[
    "backup",
    "pg_dump",
    "barman",
    "wal-g",
    "pgbackrest",
    "velero",
    "k8up",
    "volsync",
];

/// Suffixes CNPG appends to a Cluster's name for its services and secrets.
const CNPG_NAME_SUFFIXES: &[&str] = &["-rw", "-ro", "-r", "-app", "-superuser"];

/// Extensions of the files read for a job that backs a CNPG Cluster up.
pub(crate) const CNPG_BACKUP_EXTENSIONS: &[&str] =
    &["yaml", "yml", "sh", "bash", "tf", "tpl", "gotmpl", "json"];

/// The last path segment of an image name that runs a database.
const DATABASE_IMAGES: &[&str] = &[
    "postgres",
    "postgresql",
    "postgis",
    "timescaledb",
    "pgvector",
    "mysql",
    "mysql-server",
    "mariadb",
    "percona-server",
    "spilo",
    "mongo",
    "mongodb",
];

/// Words of a file that names a database backup tool, lower-cased. Each
/// tool whose name holds `backup` is covered by that word.
const BACKUP_TOOL_WORDS: &[&str] = &[
    "backup",
    "pg_dump",
    "mysqldump",
    "mariadb-dump",
    "mongodump",
    "wal-g",
    "pgbackrest",
    "barman",
    "restic",
    "kopia",
    "k8up",
    "stash.appscode",
    "volsync",
    "velero",
    "volumesnapshot",
];

/// Extensions of the files read for a backup tool, beside `Makefile`.
const BACKUP_TOOL_EXTENSIONS: &[&str] = &[
    "yaml", "yml", "sh", "bash", "tf", "json", "toml", "py", "go", "md",
];

/// File-name shapes of test sources: (prefix, suffix).
const TEST_SOURCES: &[(&str, &str)] = &[
    ("", "_test.go"),
    ("", "_test.py"),
    ("test_", ".py"),
    ("", ".test.ts"),
    ("", ".spec.ts"),
    ("", "Test.java"),
    ("", "_test.rb"),
    ("", "_spec.rb"),
];

/// Files larger than this are not read: a generated bundle or a dump.
const MAX_FILE_BYTES: u64 = 2 << 20;

/// Emit the backup facts of the databases `repo` read. `retrieved` holds
/// what the format retrievers emitted; the Terraform module kinds are read
/// from it.
pub(crate) fn retrieve(repo: &Repo, retrieved: &[ConfigPacket], snapshot_id: &str) -> Retrieved {
    let mut out = Retrieved::default();
    if repo.clusters.is_empty() && repo.statefulsets.is_empty() && repo.resources.is_empty() {
        return out;
    }
    let module_kinds = module_kinds(retrieved);
    let mut emit = |format: &'static str, rel: &str, unit: String, key: &str, fact: Fact| {
        out.packets.push(ConfigPacket {
            snapshot_id: snapshot_id.to_string(),
            format: format.to_string(),
            file_path: rel.to_string(),
            line: 0,
            unit,
            key: crate::key_ledger::declared(format, key),
            resolved_value: Some(match fact.value {
                Ok(v) => v.to_string(),
                Err(why) => format!("{}{why}", crate::UNDECIDED_PREFIX),
            }),
            resolution: fact.resolution,
            provenance: fact.provenance,
        });
    };
    for c in &repo.clusters {
        let unit = format!("cluster:{}", c.name);
        let guard = repo.unit_abstain(&c.rel, &c.name, c.namespace.as_deref(), c.image.as_deref());
        let mut covered = repo.cluster_covered(c);
        let mut schedule = repo.cluster_schedule(c);
        if let Some(why) = guard.or_else(|| c.inactive.map(str::to_string)) {
            covered.value = Err(why.clone());
            schedule = schedule.map(|mut s| {
                s.value = Err(why);
                s
            });
        }
        emit("cnpg", &c.rel, unit.clone(), CNPG_COVERED_KEY, covered);
        if let Some(s) = schedule {
            emit("cnpg", &c.rel, unit, CNPG_SCHEDULE_KEY, s);
        }
    }
    for s in &repo.statefulsets {
        let unit = format!("statefulset:{}", s.name);
        let mut fact = repo.statefulset_tool(s);
        let guard = repo
            .unit_abstain(&s.rel, &s.name, s.namespace.as_deref(), Some(&s.image))
            .or_else(|| np::placeholder_name(&s.name).then(|| np::PLACEHOLDER_REASON.into()))
            .or_else(|| s.inactive.map(str::to_string));
        if let Some(why) = guard {
            fact.value = Err(why);
        }
        emit("kubernetes", &s.rel, unit, STATEFULSET_KEY, fact);
    }
    for r in &repo.resources {
        let unit = format!("resource:{}.{}", r.ty, r.name);
        let (key, mut fact) = match r.ty.as_str() {
            "aws_db_instance" => (RDS_KEY, rds_fact(r)),
            _ => (CLOUD_SQL_KEY, cloud_sql_fact(r)),
        };
        let kind = module_kinds.get(dir_of(&r.rel)).copied();
        let guard = repo
            .terraform_abstain(r, kind)
            .or_else(|| repo.unit_abstain(&r.rel, &r.name, r.instance_name.as_deref(), None));
        if let Some(why) = guard {
            fact.value = Err(why);
        }
        emit("terraform", &r.rel, unit, key, fact);
    }
    out
}

/// The `terraform.module-kind` of each directory, from what the format
/// retrievers emitted.
pub(crate) fn module_kinds(retrieved: &[ConfigPacket]) -> BTreeMap<&str, &str> {
    retrieved
        .iter()
        .filter(|p| p.format == "terraform" && p.key == "terraform.module-kind")
        .filter_map(|p| Some((dir_of(&p.file_path), p.resolved_value.as_deref()?)))
        .collect()
}

/// One decided fact: `Ok` holds the value, `Err` why it is not judged.
pub(crate) struct Fact {
    pub(crate) value: Result<&'static str, String>,
    pub(crate) resolution: Resolution,
    pub(crate) provenance: Vec<ProvenanceStep>,
}

impl Fact {
    pub(crate) fn new(value: Result<&'static str, String>, steps: Vec<ProvenanceStep>) -> Self {
        Fact {
            value,
            resolution: Resolution::AsAuthored,
            provenance: steps,
        }
    }
}

/// A CNPG `Cluster` document.
pub(crate) struct Cluster {
    pub(crate) rel: String,
    pub(crate) name: String,
    pub(crate) namespace: Option<String>,
    /// It defines `spec.storage` or `spec.instances`: a whole Cluster, not
    /// an overlay of one.
    full: bool,
    /// It has a backup stanza or a plugin.
    pub(crate) backup: bool,
    /// It has an object store or a plugin, either of which archives WAL.
    pub(crate) wal_archive: bool,
    /// Why it runs no primary of its own, if so.
    pub(crate) inactive: Option<&'static str>,
    pub(crate) image: Option<String>,
}

/// A CNPG `ScheduledBackup` document.
struct Schedule {
    rel: String,
    cluster: String,
    suspend: bool,
}

/// A StatefulSet whose container runs a database image.
pub(crate) struct StatefulSet {
    pub(crate) rel: String,
    pub(crate) name: String,
    pub(crate) namespace: Option<String>,
    pub(crate) image: String,
    /// It mounts a persistent volume claim.
    pub(crate) storage: bool,
    pub(crate) inactive: Option<&'static str>,
}

/// An `aws_db_instance` or `google_sql_database_instance` resource.
pub(crate) struct Resource {
    pub(crate) rel: String,
    pub(crate) ty: String,
    pub(crate) name: String,
    /// The literal `identifier` or `name` attribute.
    pub(crate) instance_name: Option<String>,
    pub(crate) body: Vec<Item>,
}

/// What one walk of the repository read.
pub(crate) struct Repo<'a> {
    pub(crate) root: &'a Path,
    /// Repo-relative path and absolute path of every walked file, sorted.
    pub(crate) files: Vec<(String, PathBuf)>,
    /// Every Cluster document, whole or not; only whole ones are judged.
    pub(crate) definitions: Vec<Cluster>,
    pub(crate) clusters: Vec<Cluster>,
    schedules: Vec<Schedule>,
    pub(crate) statefulsets: Vec<StatefulSet>,
    pub(crate) resources: Vec<Resource>,
    /// Directories that hold a local-cluster config.
    local_cluster_dirs: BTreeSet<String>,
    /// Test sources: (top-level directory, path).
    test_sources: Vec<(String, PathBuf)>,
    /// The text of each test source, read on first use: (top-level
    /// directory, repo-relative path, text).
    tests: OnceCell<Vec<(String, String, String)>>,
    mentions: OnceCell<Mentions>,
}

/// The files that mention a backup.
struct Mentions {
    /// The first file that names a database backup tool.
    tool: Option<String>,
    /// Lower-cased text of each production YAML, shell, Terraform, template
    /// or JSON file that mentions a CNPG backup.
    cnpg: Vec<(String, String)>,
}

impl<'a> Repo<'a> {
    pub(crate) fn read(root: &'a Path) -> Self {
        let mut files: Vec<(String, PathBuf)> = crate::walk(root)
            .flatten()
            .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
            .map(|e| {
                let path = e.into_path();
                (crate::repo_relative(root, &path), path)
            })
            .collect();
        files.sort();
        let mut repo = Repo {
            root,
            files: Vec::new(),
            definitions: Vec::new(),
            clusters: Vec::new(),
            schedules: Vec::new(),
            statefulsets: Vec::new(),
            resources: Vec::new(),
            local_cluster_dirs: BTreeSet::new(),
            test_sources: Vec::new(),
            tests: OnceCell::new(),
            mentions: OnceCell::new(),
        };
        for (rel, path) in &files {
            let name = rel.rsplit('/').next().unwrap_or(rel);
            if TEST_SOURCES
                .iter()
                .any(|(pre, suf)| name.starts_with(pre) && name.ends_with(suf))
            {
                repo.test_sources
                    .push((top_of(rel).to_string(), path.clone()));
            }
            let ext = extension(name);
            if matches!(ext, "yaml" | "yml") {
                if tokens(stem(name)).any(|t| LOCAL_CLUSTER_STEM_TOKENS.contains(&t.as_str())) {
                    repo.local_cluster_dirs.insert(dir_of(rel).to_string());
                }
                if let Some(text) = read(path) {
                    repo.read_yaml(rel, &text);
                }
            } else if ext == "tf" {
                if let Some(text) = read(path) {
                    repo.read_terraform(rel, &text);
                }
            }
        }
        repo.files = files;
        let definitions = std::mem::take(&mut repo.definitions);
        let (full, partial): (Vec<_>, Vec<_>) = definitions.into_iter().partition(|c| c.full);
        repo.clusters = full;
        repo.definitions = partial;
        repo
    }

    fn read_yaml(&mut self, rel: &str, text: &str) {
        if text.contains(LOCAL_CLUSTER_API) {
            self.local_cluster_dirs.insert(dir_of(rel).to_string());
        }
        if !(text.contains("postgresql.cnpg.io") || text.contains("StatefulSet")) {
            return;
        }
        for doc in serde_yaml::Deserializer::from_str(text) {
            let Ok(doc) = Value::deserialize(doc) else {
                break;
            };
            let api = str_at(&doc, &["apiVersion"]).unwrap_or("");
            let kind = str_at(&doc, &["kind"]).unwrap_or("");
            let name = str_at(&doc, &["metadata", "name"]).unwrap_or("unnamed");
            let namespace = str_at(&doc, &["metadata", "namespace"]).map(str::to_string);
            let spec = doc.get("spec");
            let cnpg = api.starts_with("postgresql.cnpg.io/");
            match kind {
                "Cluster" if cnpg => self.definitions.push(Cluster {
                    rel: rel.to_string(),
                    name: name.to_string(),
                    namespace,
                    full: spec.is_some_and(|s| {
                        s.get("storage").is_some() || s.get("instances").is_some()
                    }),
                    backup: spec.is_some_and(|s| {
                        s.get("backup").is_some_and(non_empty)
                            || s.get("plugins").is_some_and(non_empty)
                    }),
                    wal_archive: spec.is_some_and(|s| {
                        s.get("backup")
                            .and_then(|b| b.get("barmanObjectStore"))
                            .is_some_and(non_empty)
                            || s.get("plugins").is_some_and(non_empty)
                    }),
                    inactive: cluster_inactive(&doc),
                    image: str_at(&doc, &["spec", "imageName"]).map(str::to_string),
                }),
                "ScheduledBackup" if cnpg => {
                    if let Some(cluster) = str_at(&doc, &["spec", "cluster", "name"]) {
                        let suspend =
                            doc.get("spec")
                                .and_then(|s| s.get("suspend"))
                                .is_some_and(|v| {
                                    v.as_bool() == Some(true) || v.as_str() == Some("true")
                                });
                        self.schedules.push(Schedule {
                            rel: rel.to_string(),
                            cluster: cluster.to_string(),
                            suspend,
                        });
                    }
                }
                "StatefulSet" => {
                    if let Some(s) = database_statefulset(rel, name, namespace, spec) {
                        self.statefulsets.push(s);
                    }
                }
                _ => {}
            }
        }
    }

    fn read_terraform(&mut self, rel: &str, text: &str) {
        if !(text.contains("aws_db_instance") || text.contains("google_sql_database_instance")) {
            return;
        }
        let Ok(items) = tf::parse_file(text) else {
            return;
        };
        for item in items {
            let Item::Block(b) = item else { continue };
            let [ty, name] = b.labels.as_slice() else {
                continue;
            };
            if b.kind != "resource"
                || !matches!(
                    ty.as_str(),
                    "aws_db_instance" | "google_sql_database_instance"
                )
            {
                continue;
            }
            let instance_name =
                ["identifier", "name"]
                    .iter()
                    .find_map(|a| match tf::get_attr(&b.body, a) {
                        Some(tf::Value::Lit(v)) => Some(v.clone()),
                        _ => None,
                    });
            self.resources.push(Resource {
                rel: rel.to_string(),
                ty: ty.clone(),
                name: name.clone(),
                instance_name,
                body: b.body,
            });
        }
    }

    /// Why a unit at `rel` named `name` is not judged, whatever its kind.
    pub(crate) fn unit_abstain(
        &self,
        rel: &str,
        name: &str,
        namespace: Option<&str>,
        image: Option<&str>,
    ) -> Option<String> {
        if let Some(seg) = rel.split('/').next().filter(|s| VENDORED_DIRS.contains(s)) {
            return Some(format!("vendored tree: {seg}"));
        }
        if let Some(token) = np::path_token(rel).or_else(|| listed(rel, NON_PRODUCTION_TOKENS)) {
            return Some(format!("non-production path: {token}"));
        }
        if let Some(token) = self.repository_token() {
            return Some(format!("non-production repository: {token}"));
        }
        for value in std::iter::once(name).chain(namespace) {
            let token = np::path_token(value)
                .or_else(|| listed(value, NON_PRODUCTION_TOKENS))
                .or_else(|| listed(value, COPY_TOKENS));
            if let Some(token) = token {
                return Some(format!(
                    "the name `{value}` marks a copy or a non-production database: {token}"
                ));
            }
        }
        if rel.ends_with(".yaml") || rel.ends_with(".yml") {
            if np::patch_fragment(Some(self.root), rel)
                || dir_of(rel).split('/').any(|s| s == PATCH_DIR)
            {
                return Some("kustomize patch fragment: the base defines the database".into());
            }
            if self.local_cluster_dirs.contains(dir_of(rel)) {
                return Some("a local-cluster config sits beside the manifest".into());
            }
            if let Some(tag) = image.and_then(image_tag) {
                let tag = tag.to_ascii_lowercase();
                if LOCAL_TAG_PREFIXES.iter().any(|p| tag.starts_with(p)) {
                    return Some(format!("a locally built image tag: {tag}"));
                }
            }
        }
        if let Some(test) = self.loaded_by_test(rel) {
            return Some(format!("a test source loads the file: {test}"));
        }
        None
    }

    /// The token of the repository's own name that marks it as sample,
    /// chaos-test or deliberately broken material.
    fn repository_token(&self) -> Option<&'static str> {
        np::root_token(self.root).or_else(|| {
            let name = match self.root.file_name() {
                Some(n) => n.to_os_string(),
                None => self.root.canonicalize().ok()?.file_name()?.to_os_string(),
            };
            listed(&name.to_string_lossy(), REPOSITORY_TOKENS)
        })
    }

    /// The test source of the file's top-level directory that names the
    /// file, if any.
    fn loaded_by_test(&self, rel: &str) -> Option<&str> {
        let tests = self.tests.get_or_init(|| {
            let root = self.root;
            self.test_sources
                .iter()
                .filter_map(|(top, path)| {
                    Some((top.clone(), crate::repo_relative(root, path), read(path)?))
                })
                .collect()
        });
        let name = rel.rsplit('/').next().unwrap_or(rel);
        let top = top_of(rel);
        tests
            .iter()
            .find(|(test_top, _, text)| test_top == top && text.contains(name))
            .map(|(_, test, _)| test.as_str())
    }

    /// Why a Terraform resource is not judged.
    pub(crate) fn terraform_abstain(&self, r: &Resource, kind: Option<&str>) -> Option<String> {
        if dir_of(&r.rel)
            .split('/')
            .any(|s| s == "module" || s == "modules")
        {
            return Some("a module directory: the caller sets the backups".into());
        }
        if kind != Some("root") {
            return Some(format!(
                "not a root module ({}): the caller sets the backups",
                kind.unwrap_or("indeterminate")
            ));
        }
        if matches!(tf::get_attr(&r.body, "count"), Some(tf::Value::Lit(n)) if n == "0") {
            return Some("count = 0: the instance is not created".into());
        }
        let copied_from = match r.ty.as_str() {
            "aws_db_instance" => &[
                "replicate_source_db",
                "replicate_source_db_cluster",
                "snapshot_identifier",
                "restore_to_point_in_time",
            ][..],
            _ => &[
                "master_instance_name",
                "replica_configuration",
                "clone",
                "restore_backup_context",
            ][..],
        };
        copied_from
            .iter()
            .find(|a| tf::has_attr_or_block(&r.body, a))
            .map(|a| format!("a replica or a restored copy ({a})"))
    }

    fn mentions(&self) -> &Mentions {
        self.mentions.get_or_init(|| {
            let mut m = Mentions {
                tool: None,
                cnpg: Vec::new(),
            };
            for (rel, path) in &self.files {
                let name = rel.rsplit('/').next().unwrap_or(rel);
                let ext = extension(name);
                let tool_file = name == "Makefile" || BACKUP_TOOL_EXTENSIONS.contains(&ext);
                let cnpg_file =
                    CNPG_BACKUP_EXTENSIONS.contains(&ext) && np::path_token(rel).is_none();
                if !((tool_file && m.tool.is_none()) || cnpg_file) {
                    continue;
                }
                let Some(text) = read(path) else { continue };
                let text = text.to_ascii_lowercase();
                let path_lower = rel.to_ascii_lowercase();
                let holds = |words: &[&str]| {
                    words
                        .iter()
                        .any(|w| text.contains(w) || path_lower.contains(w))
                };
                if tool_file && m.tool.is_none() && holds(BACKUP_TOOL_WORDS) {
                    m.tool = Some(rel.clone());
                }
                if cnpg_file && holds(CNPG_BACKUP_WORDS) {
                    m.cnpg.push((rel.clone(), text));
                }
            }
            m
        })
    }

    /// The `cluster.backup.in-repository` fact of a whole Cluster.
    fn cluster_covered(&self, c: &Cluster) -> Fact {
        let explicit =
            |file: &str, key_path: &str| vec![ProvenanceStep::new(file, key_path, "explicit")];
        // A stanza configures a backup and does not show that one runs.
        let stanza = |rel: &str| {
            Fact::new(
                Err(format!(
                    "{rel} configures a backup of the Cluster, which does not show that one runs"
                )),
                explicit(rel, "spec.backup"),
            )
        };
        if c.backup {
            return stanza(&c.rel);
        }
        if let Some(other) = self
            .clusters
            .iter()
            .chain(&self.definitions)
            .find(|o| o.name == c.name && o.backup)
        {
            return stanza(&other.rel);
        }
        if c.name.contains(['$', '%', '{', '<']) {
            if let Some(s) = self.schedules.first() {
                return Fact::new(
                    Err(format!(
                        "the Cluster name is a template and {} may name it",
                        s.rel
                    )),
                    Vec::new(),
                );
            }
        }
        if let Some(s) = self.schedules.iter().find(|s| s.cluster == c.name) {
            return Fact::new(
                Err(format!(
                    "{} schedules a backup of the Cluster, which does not show that one runs",
                    s.rel
                )),
                explicit(&s.rel, "spec.cluster.name"),
            );
        }
        let name = c.name.to_ascii_lowercase();
        if let Some((rel, _)) = self
            .mentions()
            .cnpg
            .iter()
            .find(|(rel, text)| *rel != c.rel && names_cluster(text, &name))
        {
            return Fact::new(
                Err(format!(
                    "{rel} mentions a backup and the Cluster, which does not show that one runs"
                )),
                explicit(rel, "a backup job that names the Cluster"),
            );
        }
        Fact::new(
            Ok("false"),
            vec![
                ProvenanceStep::new(&c.rel, "spec.backup", "absent"),
                ProvenanceStep::new(
                    "",
                    "ScheduledBackup or backup job naming the Cluster",
                    "absent",
                ),
            ],
        )
    }

    /// The `cluster.backup.schedule-active` fact, for a Cluster with a
    /// backup method.
    fn cluster_schedule(&self, c: &Cluster) -> Option<Fact> {
        if !c.backup {
            return None;
        }
        let named: Vec<&Schedule> = self
            .schedules
            .iter()
            .filter(|s| s.cluster == c.name)
            .collect();
        if named.is_empty() {
            return Some(Fact::new(
                Err("no ScheduledBackup of the repository names the Cluster".into()),
                Vec::new(),
            ));
        }
        let value = if named.iter().all(|s| s.suspend) {
            "false"
        } else {
            "true"
        };
        let steps = named
            .iter()
            .map(|s| ProvenanceStep::new(&s.rel, "spec.suspend", "explicit"))
            .collect();
        Some(Fact::new(Ok(value), steps))
    }

    /// The `workload.database.backup-tool` fact of a database StatefulSet.
    fn statefulset_tool(&self, s: &StatefulSet) -> Fact {
        if !s.storage {
            return Fact::new(
                Err("no persistent volume: the database keeps nothing past its pod".into()),
                Vec::new(),
            );
        }
        match &self.mentions().tool {
            Some(rel) => Fact::new(
                Err(format!(
                    "{rel} names a backup tool, which does not show that a backup runs"
                )),
                vec![ProvenanceStep::new(rel, "a backup tool", "explicit")],
            ),
            None => Fact::new(
                Ok("false"),
                vec![ProvenanceStep::new(
                    "",
                    "a backup tool in the repository",
                    "absent",
                )],
            ),
        }
    }
}

/// Why a Cluster runs no primary of its own, if so: a replica cluster,
/// hibernated, or scaled to zero.
fn cluster_inactive(doc: &Value) -> Option<&'static str> {
    let spec = doc.get("spec");
    if spec
        .and_then(|s| s.get("replica"))
        .and_then(|r| r.get("enabled"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Some("a replica cluster: its source is backed up");
    }
    let hibernation = doc
        .get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get("cnpg.io/hibernation"))
        .and_then(Value::as_str);
    if hibernation == Some("on") {
        return Some("the Cluster is hibernated");
    }
    if spec
        .and_then(|s| s.get("instances"))
        .and_then(Value::as_u64)
        == Some(0)
    {
        return Some("the Cluster runs no instances");
    }
    None
}

/// A StatefulSet whose container runs a database image, or `None`.
fn database_statefulset(
    rel: &str,
    name: &str,
    namespace: Option<String>,
    spec: Option<&Value>,
) -> Option<StatefulSet> {
    let spec = spec?;
    let pod = spec.get("template").and_then(|t| t.get("spec"));
    let image = pod
        .and_then(|p| p.get("containers"))
        .and_then(Value::as_sequence)?
        .iter()
        .filter_map(|c| c.get("image").and_then(Value::as_str))
        .find(|image| DATABASE_IMAGES.contains(&image_base(image).as_str()))?;
    let claims = spec
        .get("volumeClaimTemplates")
        .and_then(Value::as_sequence)
        .is_some_and(|v| !v.is_empty());
    let pvc = pod
        .and_then(|p| p.get("volumes"))
        .and_then(Value::as_sequence)
        .is_some_and(|v| v.iter().any(|v| v.get("persistentVolumeClaim").is_some()));
    let inactive = (spec.get("replicas").and_then(Value::as_u64) == Some(0))
        .then_some("the StatefulSet is scaled to zero");
    Some(StatefulSet {
        rel: rel.to_string(),
        name: name.to_string(),
        namespace,
        image: image.to_string(),
        storage: claims || pvc,
        inactive,
    })
}

/// The RDS fact: a retention of `0`, authored or the provider's default,
/// keeps no automated backups.
fn rds_fact(r: &Resource) -> Fact {
    let key_path = format!("{}.backup_retention_period", r.name);
    match tf::get_attr(&r.body, "backup_retention_period") {
        None => Fact {
            value: Ok("false"),
            resolution: Resolution::PlatformDefault,
            provenance: vec![
                ProvenanceStep::new(&r.rel, &key_path, "absent"),
                ProvenanceStep::new("", "backup_retention_period = 0", "platform-default"),
            ],
        },
        Some(tf::Value::Lit(n)) => {
            let step = vec![ProvenanceStep::new(&r.rel, &key_path, "explicit")];
            match n.parse::<u64>() {
                Ok(0) => Fact::new(Ok("false"), step),
                Ok(_) => Fact::new(Ok("true"), step),
                Err(_) => Fact::new(Err(format!("not a number of days: {n}")), step),
            }
        }
        Some(_) => Fact::new(
            Err("the retention period is an expression".into()),
            vec![ProvenanceStep::new(&r.rel, &key_path, "reference")],
        ),
    }
}

/// The Cloud SQL fact: `settings` with no `backup_configuration`, or one
/// with `enabled = false`, takes no automated backups.
fn cloud_sql_fact(r: &Resource) -> Fact {
    let Some(settings) = tf::get_blocks(&r.body, "settings").next() else {
        return Fact::new(Err("no literal settings block".into()), Vec::new());
    };
    let base = format!("{}.settings.backup_configuration", r.name);
    let dynamic = tf::get_blocks(&settings.body, "dynamic").any(|d| {
        d.labels
            .first()
            .is_some_and(|l| l == "backup_configuration")
    });
    if dynamic {
        return Fact::new(
            Err("the backup configuration is a dynamic block".into()),
            vec![ProvenanceStep::new(&r.rel, &base, "reference")],
        );
    }
    let Some(backup) = tf::get_blocks(&settings.body, "backup_configuration").next() else {
        return Fact::new(
            Ok("false"),
            vec![ProvenanceStep::new(&r.rel, &base, "absent")],
        );
    };
    let key_path = format!("{base}.enabled");
    let step = |role: &str| vec![ProvenanceStep::new(&r.rel, &key_path, role)];
    match tf::get_attr(&backup.body, "enabled") {
        Some(tf::Value::Lit(v)) if v == "false" => Fact::new(Ok("false"), step("explicit")),
        Some(tf::Value::Lit(v)) if v == "true" => Fact::new(Ok("true"), step("explicit")),
        None => Fact::new(
            Err("a backup configuration with no enabled attribute".into()),
            step("absent"),
        ),
        Some(_) => Fact::new(Err("enabled is an expression".into()), step("reference")),
    }
}

/// Whether lower-cased `text` names the Cluster `name` (lower-cased),
/// alone or as one of the services and secrets CNPG derives from it.
pub(crate) fn names_cluster(text: &str, name: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_';
    let ends_word = |rest: &str| !rest.starts_with(word);
    text.match_indices(name).any(|(at, _)| {
        if text[..at].ends_with(word) {
            return false;
        }
        let rest = &text[at + name.len()..];
        ends_word(rest)
            || CNPG_NAME_SUFFIXES
                .iter()
                .any(|s| rest.strip_prefix(s).is_some_and(ends_word))
    })
}

/// Whether a YAML value has content: not null, and not an empty mapping or
/// sequence.
fn non_empty(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Mapping(m) => !m.is_empty(),
        Value::Sequence(s) => !s.is_empty(),
        _ => true,
    }
}

fn str_at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v str> {
    path.iter().try_fold(doc, |v, k| v.get(k))?.as_str()
}

/// An image reference's tag, without a digest.
fn image_tag(image: &str) -> Option<&str> {
    let image = image.split('@').next().unwrap_or(image);
    let last = image.rsplit('/').next().unwrap_or(image);
    last.split_once(':').map(|(_, tag)| tag)
}

/// The last path segment of an image name, without tag or digest,
/// lower-cased.
pub(crate) fn image_base(image: &str) -> String {
    let image = image.split('@').next().unwrap_or(image);
    let last = image.rsplit('/').next().unwrap_or(image);
    last.split(':').next().unwrap_or(last).to_ascii_lowercase()
}

/// The lower-cased alphanumeric tokens of `s`.
fn tokens(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(str::to_lowercase)
}

/// The first token of `s` that `list` holds.
pub(crate) fn listed(s: &str, list: &[&'static str]) -> Option<&'static str> {
    tokens(s).find_map(|t| list.iter().copied().find(|w| *w == t))
}

pub(crate) fn read(path: &Path) -> Option<String> {
    let len = std::fs::metadata(path).ok()?.len();
    (len <= MAX_FILE_BYTES)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
}

pub(crate) fn dir_of(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(d, _)| d)
}

/// The first segment of a path in a directory, else `""`.
fn top_of(rel: &str) -> &str {
    rel.split_once('/').map_or("", |(top, _)| top)
}

pub(crate) fn extension(name: &str) -> &str {
    name.rsplit_once('.').map_or("", |(_, e)| e)
}

fn stem(name: &str) -> &str {
    name.rsplit_once('.').map_or(name, |(s, _)| s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvl_core::Verdict::{self, Abstain, Satisfies, Violates};
    use rvl_spec::{ConfigExpect, ConfigKeySpec, SpecCache, SpecFile};

    const KEYS: &[(&str, &str)] = &[
        ("cnpg", CNPG_COVERED_KEY),
        ("cnpg", CNPG_SCHEDULE_KEY),
        ("terraform", RDS_KEY),
        ("terraform", CLOUD_SQL_KEY),
        ("kubernetes", STATEFULSET_KEY),
    ];

    /// Scan the repository `repo` made of `files` the way the lane does, and
    /// judge each backup key with `equals: "true"`. Returns `(unit, key,
    /// verdict, value)` rows.
    fn verdicts(repo: &str, files: &[(&str, &str)]) -> Vec<(String, String, Verdict, String)> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(repo);
        for (rel, contents) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
        let got = crate::retrieve_repo(&root, "snap");
        let specs = SpecCache::from_file(SpecFile {
            config_keys: KEYS
                .iter()
                .map(|(format, key)| ConfigKeySpec {
                    format: format.to_string(),
                    key: key.to_string(),
                    expect: ConfigExpect::Equals {
                        value: "true".into(),
                    },
                    confidence: 0.9,
                    rationale: String::new(),
                    control: "RC-030".into(),
                    severity: "high".into(),
                    fix: String::new(),
                    gate: String::new(),
                })
                .collect(),
            ..Default::default()
        });
        got.packets
            .iter()
            .filter(|p| KEYS.iter().any(|(f, k)| p.format == *f && p.key == *k))
            .map(|p| {
                let f = crate::eval::evaluate(p, &got.predicates, &specs);
                (
                    p.unit.clone(),
                    p.key.clone(),
                    f.verdict,
                    p.resolved_value.clone().unwrap_or_default(),
                )
            })
            .collect()
    }

    /// The verdict of `key`, which the repository must emit exactly once.
    fn verdict(repo: &str, files: &[(&str, &str)], key: &str) -> Verdict {
        let rows = verdicts(repo, files);
        let row: Vec<_> = rows.iter().filter(|r| r.1 == key).collect();
        assert_eq!(row.len(), 1, "{key}: {rows:?}");
        row[0].2
    }

    fn cluster(name: &str, extra: &str) -> String {
        format!(
            "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n  name: {name}\nspec:\n  instances: 3\n  storage:\n    size: 10Gi\n{extra}"
        )
    }

    const OBJECT_STORE: &str =
        "  backup:\n    barmanObjectStore:\n      destinationPath: s3://acme/pg\n";

    fn scheduled(cluster: &str, suspend: bool) -> String {
        format!(
            "apiVersion: postgresql.cnpg.io/v1\nkind: ScheduledBackup\nmetadata:\n  name: nightly\nspec:\n  schedule: \"0 0 0 * * *\"\n  suspend: {suspend}\n  cluster:\n    name: {cluster}\n"
        )
    }

    #[test]
    fn a_cluster_backed_up_nowhere_violates_and_a_scheduled_twin_abstains() {
        let pg = cluster("orders", "");
        let key = CNPG_COVERED_KEY;
        assert_eq!(
            verdict("platform", &[("k8s/db/cluster.yaml", &pg)], key),
            Violates
        );
        // A ScheduledBackup, suspended or not, does not show that a backup
        // runs: the fact is undecided and names its file.
        for suspend in [false, true] {
            let schedule = scheduled("orders", suspend);
            let files = [
                ("k8s/db/cluster.yaml", pg.as_str()),
                ("k8s/db/backup.yaml", schedule.as_str()),
            ];
            let rows = verdicts("platform", &files);
            let row = rows.iter().find(|r| r.1 == key).unwrap();
            assert_eq!(row.2, Abstain, "{suspend}");
            assert!(row.3.contains("k8s/db/backup.yaml"), "{}", row.3);
        }
        // A ScheduledBackup of another Cluster backs nothing of this one up.
        let other = scheduled("billing", false);
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            ("k8s/db/backup.yaml", other.as_str()),
        ];
        assert_eq!(verdict("platform", &files, key), Violates);
    }

    #[test]
    fn a_comment_that_mentions_a_backup_and_the_cluster_abstains() {
        let pg = cluster("orders", "");
        let note = "# TODO: no backup of orders yet
apiVersion: v1
kind: ConfigMap
metadata:
  name: notes
";
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            ("k8s/db/notes.yaml", note),
        ];
        let rows = verdicts("platform", &files);
        let row = rows.iter().find(|r| r.1 == CNPG_COVERED_KEY).unwrap();
        assert_eq!(row.2, Abstain);
        assert!(row.3.contains("k8s/db/notes.yaml"), "{}", row.3);
    }

    #[test]
    fn a_backup_stanza_on_another_definition_or_a_dump_job_abstains() {
        let pg = cluster("orders", "");
        let key = CNPG_COVERED_KEY;
        let overlay = format!(
            "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n  name: orders\nspec:\n{OBJECT_STORE}"
        );
        let files = [
            ("k8s/base/cluster.yaml", pg.as_str()),
            ("k8s/prod/cluster-backup.yaml", overlay.as_str()),
        ];
        assert_eq!(verdict("platform", &files, key), Abstain);
        let dump = "apiVersion: batch/v1\nkind: CronJob\nmetadata:\n  name: dump\nspec:\n  schedule: \"@daily\"\n  jobTemplate:\n    spec:\n      template:\n        spec:\n          containers:\n            - name: dump\n              image: postgres:16\n              command: [\"pg_dump\"]\n              envFrom:\n                - secretRef:\n                    name: orders-app\n";
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            ("k8s/jobs/dump.yaml", dump),
        ];
        assert_eq!(verdict("platform", &files, key), Abstain);
        // The same job for a Cluster of another name.
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            (
                "k8s/jobs/dump.yaml",
                &dump.replace("orders-app", "orderstwo-app"),
            ),
        ];
        assert_eq!(verdict("platform", &files, key), Violates);
    }

    #[test]
    fn suspended_scheduled_backups_violate_and_an_active_twin_satisfies() {
        let pg = cluster("orders", OBJECT_STORE);
        let key = CNPG_SCHEDULE_KEY;
        for (suspend, expected) in [(true, Violates), (false, Satisfies)] {
            let schedule = scheduled("orders", suspend);
            let files = [
                ("k8s/db/cluster.yaml", pg.as_str()),
                ("k8s/db/backup.yaml", schedule.as_str()),
            ];
            assert_eq!(verdict("platform", &files, key), expected, "{suspend}");
            assert_eq!(verdict("platform", &files, CNPG_COVERED_KEY), Abstain);
        }
        // No ScheduledBackup at all: an on-demand backup may run elsewhere.
        assert_eq!(
            verdict("platform", &[("k8s/db/cluster.yaml", &pg)], key),
            Abstain
        );
    }

    #[test]
    fn an_inactive_templated_or_copied_cluster_abstains() {
        let key = CNPG_COVERED_KEY;
        for pg in [
            cluster("orders", "  replica:\n    enabled: true\n"),
            cluster("orders", "").replace("instances: 3", "instances: 0"),
            cluster("orders", "").replace(
                "  name: orders\n",
                "  name: orders\n  annotations:\n    cnpg.io/hibernation: \"on\"\n",
            ),
            cluster("orders-restore", ""),
            cluster("orders", "  imageName: ghcr.io/acme/postgres:dev-16\n"),
        ] {
            assert_eq!(
                verdict("platform", &[("k8s/db/cluster.yaml", &pg)], key),
                Abstain,
                "{pg}"
            );
        }
        let templated = cluster("${CLUSTER}", "");
        let schedule = scheduled("main", false);
        let files = [
            ("k8s/db/cluster.yaml", templated.as_str()),
            ("k8s/db/backup.yaml", schedule.as_str()),
        ];
        assert_eq!(verdict("platform", &files, key), Abstain);
    }

    #[test]
    fn a_fixture_or_chaos_test_cluster_abstains_and_a_service_twin_is_judged() {
        let pg = cluster("orders", "");
        let key = CNPG_COVERED_KEY;
        for (repo, rel) in [
            ("platform", "misconfiguration/cluster.yaml"),
            ("platform", "rules/cnpg/cluster.yaml"),
            ("platform", "loadtest/cluster.yaml"),
            ("platform", "third_party/acme/cluster.yaml"),
            ("platform", "k8s/patches/cluster.yaml"),
            ("pg-chaos", "clusters/cluster.yaml"),
            ("insecure-stack", "clusters/cluster.yaml"),
        ] {
            assert_eq!(verdict(repo, &[(rel, &pg)], key), Abstain, "{repo} {rel}");
        }
        assert_eq!(
            verdict("platform", &[("clusters/cluster.yaml", &pg)], key),
            Violates
        );
    }

    #[test]
    fn a_cluster_beside_a_local_cluster_config_or_loaded_by_a_test_abstains() {
        let pg = cluster("orders", "");
        let key = CNPG_COVERED_KEY;
        let local = [
            ("deploy/cluster.yaml", pg.as_str()),
            ("deploy/kind-config.yaml", "kind: Cluster\nnodes: []\n"),
        ];
        assert_eq!(verdict("platform", &local, key), Abstain);
        let tested = [
            ("deploy/cluster.yaml", pg.as_str()),
            (
                "deploy/e2e_suite_test.go",
                "package e2e\n\nconst manifest = \"cluster.yaml\"\n",
            ),
        ];
        assert_eq!(verdict("platform", &tested, key), Abstain);
        // A test of another tree does not load this one.
        let elsewhere = [
            ("deploy/cluster.yaml", pg.as_str()),
            (
                "operator/e2e_suite_test.go",
                "package e2e\n\nconst manifest = \"cluster.yaml\"\n",
            ),
        ];
        assert_eq!(verdict("platform", &elsewhere, key), Violates);
    }

    const PROVIDER: &str = "provider \"aws\" {\n  region = \"us-east-1\"\n}\n";

    fn rds(attrs: &str) -> String {
        format!(
            "{PROVIDER}resource \"aws_db_instance\" \"orders\" {{\n  engine = \"postgres\"\n  instance_class = \"db.t3.micro\"\n{attrs}}}\n"
        )
    }

    #[test]
    fn rds_without_retention_violates_and_a_retained_twin_satisfies() {
        for (attrs, expected) in [
            ("  backup_retention_period = 0\n", Violates),
            ("", Violates),
            ("  backup_retention_period = 7\n", Satisfies),
            ("  backup_retention_period = var.days\n", Abstain),
        ] {
            let tf = rds(attrs);
            assert_eq!(
                verdict("platform", &[("infra/main.tf", &tf)], RDS_KEY),
                expected,
                "{attrs:?}"
            );
        }
    }

    #[test]
    fn an_rds_copy_module_or_uncreated_instance_abstains() {
        for attrs in [
            "  replicate_source_db = \"orders-primary\"\n",
            "  snapshot_identifier = \"snap-1\"\n",
            "  restore_to_point_in_time {\n    use_latest_restorable_time = true\n  }\n",
            "  count = 0\n",
            "  identifier = \"orders-staging\"\n",
        ] {
            let tf = rds(attrs);
            assert_eq!(
                verdict("platform", &[("infra/main.tf", &tf)], RDS_KEY),
                Abstain,
                "{attrs:?}"
            );
        }
        // A reusable module: no provider configuration of its own.
        let module = "resource \"aws_db_instance\" \"orders\" {\n  engine = \"postgres\"\n}\n";
        assert_eq!(
            verdict("platform", &[("infra/main.tf", module)], RDS_KEY),
            Abstain
        );
        let tf = rds("");
        assert_eq!(
            verdict("platform", &[("modules/db/main.tf", &tf)], RDS_KEY),
            Abstain
        );
    }

    fn cloud_sql(settings: &str, attrs: &str) -> String {
        format!(
            "provider \"google\" {{\n  project = \"acme\"\n}}\nresource \"google_sql_database_instance\" \"orders\" {{\n  database_version = \"POSTGRES_16\"\n{attrs}  settings {{\n    tier = \"db-f1-micro\"\n{settings}  }}\n}}\n"
        )
    }

    #[test]
    fn cloud_sql_without_backups_violates_and_an_enabled_twin_satisfies() {
        for (settings, expected) in [
            ("", Violates),
            ("    backup_configuration {\n      enabled = false\n    }\n", Violates),
            ("    backup_configuration {\n      enabled = true\n    }\n", Satisfies),
            (
                "    dynamic \"backup_configuration\" {\n      for_each = var.backups\n      content {\n        enabled = true\n      }\n    }\n",
                Abstain,
            ),
        ] {
            let tf = cloud_sql(settings, "");
            assert_eq!(
                verdict("platform", &[("infra/sql.tf", &tf)], CLOUD_SQL_KEY),
                expected,
                "{settings:?}"
            );
        }
        let replica = cloud_sql("", "  master_instance_name = \"orders-primary\"\n");
        assert_eq!(
            verdict("platform", &[("infra/sql.tf", &replica)], CLOUD_SQL_KEY),
            Abstain
        );
    }

    fn statefulset(image: &str, extra: &str) -> String {
        format!(
            "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\nspec:\n  replicas: 1\n  serviceName: db\n  template:\n    spec:\n      containers:\n        - name: db\n          image: {image}\n  volumeClaimTemplates:\n    - metadata:\n        name: data\n      spec:\n        resources:\n          requests:\n            storage: 10Gi\n{extra}"
        )
    }

    #[test]
    fn a_database_statefulset_without_a_backup_tool_violates_and_a_twin_with_one_abstains() {
        let sts = statefulset("docker.io/library/postgres:16", "");
        let files = [("k8s/db.yaml", sts.as_str())];
        assert_eq!(verdict("platform", &files, STATEFULSET_KEY), Violates);
        // A file that names a backup tool does not show that a backup runs:
        // the fact is undecided and names that file.
        let script = "#!/bin/sh\nmysqldump --all-databases > /dump.sql\n";
        let readme = "# Orders\n\nWe have no backup yet.\n";
        for (rel, text) in [("ops/dump.sh", script), ("README.md", readme)] {
            let files = [("k8s/db.yaml", sts.as_str()), (rel, text)];
            let rows = verdicts("platform", &files);
            let row = rows.iter().find(|r| r.1 == STATEFULSET_KEY).unwrap();
            assert_eq!(row.2, Abstain, "{rel}");
            assert!(row.3.contains(rel), "{}", row.3);
        }
        // A StatefulSet that runs no database is not asked.
        let cache = statefulset("redis:7", "");
        assert!(verdicts("platform", &[("k8s/cache.yaml", &cache)]).is_empty());
    }

    #[test]
    fn a_database_statefulset_with_no_volume_or_no_replicas_abstains() {
        let ephemeral = statefulset("mongo:7", "").replace("  volumeClaimTemplates:", "  x:");
        let parked = statefulset("mongo:7", "").replace("replicas: 1", "replicas: 0");
        for sts in [ephemeral, parked] {
            assert_eq!(
                verdict("platform", &[("k8s/db.yaml", &sts)], STATEFULSET_KEY),
                Abstain,
                "{sts}"
            );
        }
    }

    #[test]
    fn names_cluster_reads_whole_names_and_the_derived_services() {
        assert!(names_cluster("host: orders-rw.db.svc", "orders"));
        assert!(names_cluster("secret: orders-superuser", "orders"));
        assert!(names_cluster("cluster orders", "orders"));
        assert!(!names_cluster("host: orders-api", "orders"));
        assert!(!names_cluster("myorders", "orders"));
    }
}
