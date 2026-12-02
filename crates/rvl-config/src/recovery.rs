//! The point-in-time recovery facts of the databases a repository deploys.
//!
//! A database recovers to a point in time only from a base backup and the
//! log written since: PostgreSQL's WAL archive, MySQL's binary log. A
//! scheduled snapshot or dump restores to the moment it ran and no later.
//! This module reads what [`crate::backups`] parsed of the repository and
//! emits one fact per database, each decided by a single expectation
//! (`true` recovers to a point in time):
//!
//!   * `cnpg` `cluster.backup.wal-archive-in-repository` (a Cluster that
//!     defines its storage or instances): `false` when the Cluster has no
//!     object store and no plugin, no other definition of the same name has
//!     a backup stanza or a plugin, and no other YAML, shell, Terraform,
//!     template or JSON file outside a non-production path mentions a WAL
//!     archiver and the Cluster's name (or one of the services and secrets
//!     CNPG derives from it); undecided, with the file in the reason, when
//!     one does. A `ScheduledBackup` alone leaves it `false`. Never `true`.
//!   * `terraform` `resource.aws_db_instance.point-in-time-recovery`:
//!     `false` for an authored `backup_retention_period = 0`, `true` for a
//!     positive literal; undecided when the attribute is absent or an
//!     expression.
//!   * `terraform` `resource.aws_db_instance.backup_retention_period.authored`:
//!     `false` when the resource leaves `backup_retention_period` to the
//!     provider, `true` when it sets it.
//!   * `terraform` `resource.google_sql_database_instance.point-in-time-recovery`
//!     (an instance with a `settings` block and a literal
//!     `database_version`): for PostgreSQL, `point_in_time_recovery_enabled`;
//!     for MySQL, `binary_log_enabled`; `false` when the flag is absent or
//!     `false`, `true` when it is `true`. SQL Server and other engines are
//!     undecided.
//!   * `kubernetes` `workload.database.wal-archive-tool` (a StatefulSet
//!     running a PostgreSQL or MySQL family image on a persistent volume):
//!     undecided, with the file in the reason, when a file of the repository
//!     names a WAL or binary-log archiver or its setting; else `false`.
//!     Never `true`.
//!
//! The units not judged are those [`crate::backups`] does not judge, plus a
//! repository whose owner or name marks it as sample or test material and a
//! database StatefulSet beside a CNPG Cluster.

use crate::backups::{self as db, Cluster, Fact, Repo, Resource, StatefulSet};
use crate::non_production as np;
use crate::terraform::{self as tf, Item};
use crate::{ConfigPacket, ProvenanceStep, Resolution, Retrieved};
use std::path::Path;

/// Whether anything in the repository archives a CNPG Cluster's WAL.
const CNPG_KEY: &str = "cluster.backup.wal-archive-in-repository";

/// Whether an RDS instance keeps the backups point-in-time recovery reads.
const RDS_KEY: &str = "resource.aws_db_instance.point-in-time-recovery";

/// Whether an RDS instance sets its backup retention itself.
const RDS_AUTHORED_KEY: &str = "resource.aws_db_instance.backup_retention_period.authored";

/// Whether a Cloud SQL instance recovers to a point in time.
const CLOUD_SQL_KEY: &str = "resource.google_sql_database_instance.point-in-time-recovery";

/// Whether the repository of a database StatefulSet archives its log.
const STATEFULSET_KEY: &str = "workload.database.wal-archive-tool";

/// Owner and repository-name tokens, on top of [`np::root_token`] and
/// [`db::REPOSITORY_TOKENS`], of test, fixture, proof-of-concept and
/// snippet repositories.
const REPOSITORY_TOKENS: &[&str] = &[
    "test",
    "tests",
    "testing",
    "e2e",
    "fixture",
    "fixtures",
    "mocks",
    "fake",
    "sandbox",
    "poc",
    "quickstart",
    "scenarios",
    "snippets",
    "bootcamp",
];

/// Words of a file that archives a CNPG Cluster's WAL, lower-cased.
const WAL_ARCHIVE_WORDS: &[&str] = &["barman", "wal-g", "pgbackrest", "objectstore", "archive"];

/// The last path segment of an image name that runs PostgreSQL or MySQL.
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
];

/// Words of a file that names a WAL or binary-log archiver, or the server
/// setting that turns archiving on, lower-cased.
const ARCHIVE_TOOL_WORDS: &[&str] = &[
    "wal-g",
    "walg",
    "wal-e",
    "pgbackrest",
    "barman",
    "archive_command",
    "archive_mode",
    "log_bin",
    "log-bin",
    "binlog",
    "xtrabackup",
    "mariabackup",
];

/// Extensions of the files read for a log archiver.
const ARCHIVE_TOOL_EXTENSIONS: &[&str] = &[
    "yaml", "yml", "sh", "bash", "tf", "json", "toml", "conf", "cnf", "cfg", "ini", "config", "md",
];

/// Emit the point-in-time recovery facts of the databases `repo` read.
/// `retrieved` holds what the format retrievers emitted; the Terraform
/// module kinds are read from it.
pub(crate) fn retrieve(repo: &Repo, retrieved: &[ConfigPacket], snapshot_id: &str) -> Retrieved {
    let mut out = Retrieved::default();
    let statefulsets: Vec<&StatefulSet> = repo
        .statefulsets
        .iter()
        .filter(|s| DATABASE_IMAGES.contains(&db::image_base(&s.image).as_str()))
        .collect();
    if repo.clusters.is_empty() && statefulsets.is_empty() && repo.resources.is_empty() {
        return out;
    }
    let module_kinds = db::module_kinds(retrieved);
    let repository = repository_token(repo.root).map(|t| format!("non-production repository: {t}"));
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
    let archives = (!repo.clusters.is_empty()).then(|| wal_archive_files(repo));
    for c in &repo.clusters {
        let mut fact = cluster_fact(repo, c, archives.as_deref().unwrap_or_default());
        let guard = repository.clone().or_else(|| {
            repo.unit_abstain(&c.rel, &c.name, c.namespace.as_deref(), c.image.as_deref())
                .or_else(|| c.inactive.map(str::to_string))
        });
        if let Some(why) = guard {
            fact.value = Err(why);
        }
        emit(
            "cnpg",
            &c.rel,
            format!("cluster:{}", c.name),
            CNPG_KEY,
            fact,
        );
    }
    let tool = (!statefulsets.is_empty())
        .then(|| archive_tool_file(repo))
        .flatten();
    for s in statefulsets {
        let mut fact = statefulset_fact(s, tool.as_deref());
        let guard = repository.clone().or_else(|| {
            repo.unit_abstain(&s.rel, &s.name, s.namespace.as_deref(), Some(&s.image))
                .or_else(|| np::placeholder_name(&s.name).then(|| np::PLACEHOLDER_REASON.into()))
                .or_else(|| s.inactive.map(str::to_string))
                .or_else(|| beside_cluster(repo, &s.rel))
        });
        if let Some(why) = guard {
            fact.value = Err(why);
        }
        let unit = format!("statefulset:{}", s.name);
        emit("kubernetes", &s.rel, unit, STATEFULSET_KEY, fact);
    }
    for r in &repo.resources {
        let unit = format!("resource:{}.{}", r.ty, r.name);
        let kind = module_kinds.get(db::dir_of(&r.rel)).copied();
        let guard = repository.clone().or_else(|| {
            repo.terraform_abstain(r, kind)
                .or_else(|| repo.unit_abstain(&r.rel, &r.name, r.instance_name.as_deref(), None))
        });
        let facts = match r.ty.as_str() {
            "aws_db_instance" => vec![(RDS_KEY, rds_fact(r)), (RDS_AUTHORED_KEY, rds_authored(r))],
            _ => vec![(CLOUD_SQL_KEY, cloud_sql_fact(r))],
        };
        for (key, mut fact) in facts {
            if let Some(why) = &guard {
                fact.value = Err(why.clone());
            }
            emit("terraform", &r.rel, unit.clone(), key, fact);
        }
    }
    out
}

/// The token of the repository's owner or name, read from the scanned
/// root's directory name and the `origin` remote, that marks it as sample
/// or test material.
fn repository_token(root: &Path) -> Option<&'static str> {
    let mut names = Vec::new();
    match root.file_name() {
        Some(n) => names.push(n.to_string_lossy().into_owned()),
        None => names.extend(
            root.canonicalize()
                .ok()
                .and_then(|p| Some(p.file_name()?.to_string_lossy().into_owned())),
        ),
    }
    if let Some(config) = db::read(&root.join(".git").join("config")) {
        names.extend(origin_owner_and_name(&config));
    }
    names.iter().find_map(|n| {
        np::root_token(Path::new(n))
            .or_else(|| db::listed(n, db::REPOSITORY_TOKENS))
            .or_else(|| db::listed(n, REPOSITORY_TOKENS))
    })
}

/// The owner and the repository name of the `origin` remote's URL in a
/// git config.
fn origin_owner_and_name(config: &str) -> Vec<String> {
    let mut in_origin = false;
    for line in config.lines().map(str::trim) {
        if line.starts_with('[') {
            in_origin = line == "[remote \"origin\"]";
            continue;
        }
        let Some(url) = line
            .strip_prefix("url")
            .map(str::trim_start)
            .and_then(|l| l.strip_prefix('='))
            .filter(|_| in_origin)
        else {
            continue;
        };
        let url = url.trim().trim_end_matches('/');
        let url = url.strip_suffix(".git").unwrap_or(url);
        let mut parts = url.rsplit(['/', ':']);
        return parts.by_ref().take(2).map(str::to_string).collect();
    }
    Vec::new()
}

/// Lower-cased text of each production YAML, shell, Terraform, template or
/// JSON file that mentions a WAL archiver in its text or its path.
fn wal_archive_files(repo: &Repo) -> Vec<(String, String)> {
    repo.files
        .iter()
        .filter(|(rel, _)| {
            let name = rel.rsplit('/').next().unwrap_or(rel);
            db::CNPG_BACKUP_EXTENSIONS.contains(&db::extension(name))
                && np::path_token(rel).is_none()
        })
        .filter_map(|(rel, path)| {
            let text = db::read(path)?.to_ascii_lowercase();
            let path_lower = rel.to_ascii_lowercase();
            WAL_ARCHIVE_WORDS
                .iter()
                .any(|w| text.contains(w) || path_lower.contains(w))
                .then(|| (rel.clone(), text))
        })
        .collect()
}

/// The first file of the repository that names a log archiver.
fn archive_tool_file(repo: &Repo) -> Option<String> {
    repo.files.iter().find_map(|(rel, path)| {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        if !ARCHIVE_TOOL_EXTENSIONS.contains(&db::extension(name)) {
            return None;
        }
        let text = db::read(path)?.to_ascii_lowercase();
        let path_lower = rel.to_ascii_lowercase();
        ARCHIVE_TOOL_WORDS
            .iter()
            .any(|w| text.contains(w) || path_lower.contains(w))
            .then(|| rel.clone())
    })
}

/// The `cluster.backup.wal-archive-in-repository` fact of a whole Cluster.
/// `archives` holds the files that mention a WAL archiver.
fn cluster_fact(repo: &Repo, c: &Cluster, archives: &[(String, String)]) -> Fact {
    let explicit =
        |file: &str, key_path: &str| vec![ProvenanceStep::new(file, key_path, "explicit")];
    if c.wal_archive {
        return Fact::new(
            Err(format!("{} configures a WAL archive of the Cluster", c.rel)),
            explicit(&c.rel, "spec.backup.barmanObjectStore"),
        );
    }
    if let Some(other) = repo
        .clusters
        .iter()
        .chain(&repo.definitions)
        .find(|o| o.name == c.name && o.rel != c.rel && o.backup)
    {
        return Fact::new(
            Err(format!(
                "{} configures a backup of the Cluster, which may archive its WAL",
                other.rel
            )),
            explicit(&other.rel, "spec.backup"),
        );
    }
    let name = c.name.to_ascii_lowercase();
    if let Some((rel, _)) = archives
        .iter()
        .find(|(rel, text)| *rel != c.rel && db::names_cluster(text, &name))
    {
        return Fact::new(
            Err(format!(
                "{rel} mentions a WAL archive and the Cluster, which may archive its WAL"
            )),
            explicit(rel, "a WAL archive naming the Cluster"),
        );
    }
    Fact::new(
        Ok("false"),
        vec![
            ProvenanceStep::new(&c.rel, "spec.backup.barmanObjectStore", "absent"),
            ProvenanceStep::new(&c.rel, "spec.plugins", "absent"),
            ProvenanceStep::new("", "a WAL archive naming the Cluster", "absent"),
        ],
    )
}

/// The `workload.database.wal-archive-tool` fact of a database StatefulSet.
/// `tool` is the first file that names a log archiver.
fn statefulset_fact(s: &StatefulSet, tool: Option<&str>) -> Fact {
    if !s.storage {
        return Fact::new(
            Err("no persistent volume: the database keeps nothing past its pod".into()),
            Vec::new(),
        );
    }
    match tool {
        Some(rel) => Fact::new(
            Err(format!(
                "{rel} names a log archiver, which may archive the database's log"
            )),
            vec![ProvenanceStep::new(rel, "a log archiver", "explicit")],
        ),
        None => Fact::new(
            Ok("false"),
            vec![ProvenanceStep::new(
                "",
                "a log archiver in the repository",
                "absent",
            )],
        ),
    }
}

/// Why a StatefulSet at `rel` is not judged when a CNPG Cluster shares its
/// directory: the Cluster is the database, and the StatefulSet a store
/// beside it.
fn beside_cluster(repo: &Repo, rel: &str) -> Option<String> {
    let dir = db::dir_of(rel);
    repo.clusters
        .iter()
        .chain(&repo.definitions)
        .find(|c| db::dir_of(&c.rel) == dir)
        .map(|c| format!("a CNPG Cluster shares the directory: {}", c.rel))
}

/// The RDS fact: an authored retention of `0` keeps no automated backups,
/// so the instance has nothing to recover to a point in time from.
fn rds_fact(r: &Resource) -> Fact {
    let key_path = format!("{}.backup_retention_period", r.name);
    match tf::get_attr(&r.body, "backup_retention_period") {
        None => Fact::new(
            Err("no backup_retention_period attribute: the provider sets it".into()),
            vec![ProvenanceStep::new(&r.rel, &key_path, "absent")],
        ),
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

/// Whether an RDS instance sets `backup_retention_period` at all.
fn rds_authored(r: &Resource) -> Fact {
    let key_path = format!("{}.backup_retention_period", r.name);
    match tf::get_attr(&r.body, "backup_retention_period") {
        None => Fact {
            value: Ok("false"),
            resolution: Resolution::PlatformDefault,
            provenance: vec![
                ProvenanceStep::new(&r.rel, &key_path, "absent"),
                ProvenanceStep::new("", "backup_retention_period", "platform-default"),
            ],
        },
        Some(_) => Fact::new(
            Ok("true"),
            vec![ProvenanceStep::new(&r.rel, &key_path, "explicit")],
        ),
    }
}

/// The Cloud SQL fact: a PostgreSQL instance recovers to a point in time
/// with `point_in_time_recovery_enabled`, a MySQL one with
/// `binary_log_enabled`, both in `settings.backup_configuration`.
fn cloud_sql_fact(r: &Resource) -> Fact {
    let Some(settings) = tf::get_blocks(&r.body, "settings").next() else {
        return Fact::new(Err("no literal settings block".into()), Vec::new());
    };
    let version_path = format!("{}.database_version", r.name);
    let version = match tf::get_attr(&r.body, "database_version") {
        Some(tf::Value::Lit(v)) => v.to_ascii_uppercase(),
        Some(_) => {
            return Fact::new(
                Err("the database version is an expression".into()),
                vec![ProvenanceStep::new(&r.rel, &version_path, "reference")],
            )
        }
        None => {
            return Fact::new(
                Err("no database_version attribute".into()),
                vec![ProvenanceStep::new(&r.rel, &version_path, "absent")],
            )
        }
    };
    let flag = if version.starts_with("POSTGRES") {
        "point_in_time_recovery_enabled"
    } else if version.starts_with("MYSQL") {
        "binary_log_enabled"
    } else {
        return Fact::new(
            Err(format!("no point-in-time recovery flag for {version}")),
            vec![ProvenanceStep::new(&r.rel, &version_path, "explicit")],
        );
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
    let key_path = format!("{base}.{flag}");
    let step = |role: &str| {
        vec![
            ProvenanceStep::new(&r.rel, &version_path, "explicit"),
            ProvenanceStep::new(&r.rel, &key_path, role),
        ]
    };
    let body: &[Item] = tf::get_blocks(&settings.body, "backup_configuration")
        .next()
        .map_or(&[], |b| &b.body);
    match tf::get_attr(body, flag) {
        None => Fact::new(Ok("false"), step("absent")),
        Some(tf::Value::Lit(v)) if v == "false" => Fact::new(Ok("false"), step("explicit")),
        Some(tf::Value::Lit(v)) if v == "true" => Fact::new(Ok("true"), step("explicit")),
        Some(_) => Fact::new(Err(format!("{flag} is an expression")), step("reference")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvl_core::Verdict::{self, Abstain, Satisfies, Violates};
    use rvl_spec::{ConfigExpect, ConfigKeySpec, SpecCache, SpecFile};

    const KEYS: &[(&str, &str)] = &[
        ("cnpg", CNPG_KEY),
        ("terraform", RDS_KEY),
        ("terraform", RDS_AUTHORED_KEY),
        ("terraform", CLOUD_SQL_KEY),
        ("kubernetes", STATEFULSET_KEY),
    ];

    /// Scan the repository `repo` made of `files` the way the lane does, and
    /// judge each recovery key with `equals: "true"`. Returns `(key,
    /// verdict, value)` rows.
    fn verdicts(repo: &str, files: &[(&str, &str)]) -> Vec<(String, Verdict, String)> {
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
                    control: "RC-054".into(),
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
        let row: Vec<_> = rows.iter().filter(|r| r.0 == key).collect();
        assert_eq!(row.len(), 1, "{key}: {rows:?}");
        row[0].1
    }

    fn cluster(name: &str, extra: &str) -> String {
        format!(
            "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n  name: {name}\nspec:\n  instances: 3\n  storage:\n    size: 10Gi\n{extra}"
        )
    }

    const OBJECT_STORE: &str =
        "  backup:\n    barmanObjectStore:\n      destinationPath: s3://acme/pg\n";

    const SCHEDULED: &str = "apiVersion: postgresql.cnpg.io/v1\nkind: ScheduledBackup\nmetadata:\n  name: nightly\nspec:\n  schedule: \"0 0 0 * * *\"\n  method: volumeSnapshot\n  cluster:\n    name: orders\n";

    #[test]
    fn a_cluster_with_no_wal_archive_violates_and_an_archived_twin_abstains() {
        let pg = cluster("orders", "");
        assert_eq!(
            verdict("platform", &[("k8s/db/cluster.yaml", &pg)], CNPG_KEY),
            Violates
        );
        // A schedule with no object store takes snapshots, not WAL.
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            ("k8s/db/backup.yaml", SCHEDULED),
        ];
        assert_eq!(verdict("platform", &files, CNPG_KEY), Violates);
        // A snapshot-only backup stanza archives no WAL either.
        let snapshots = cluster(
            "orders",
            "  backup:\n    volumeSnapshot:\n      className: csi\n",
        );
        assert_eq!(
            verdict("platform", &[("k8s/db/cluster.yaml", &snapshots)], CNPG_KEY),
            Violates
        );
        let plugin = cluster(
            "orders",
            "  plugins:\n    - name: barman-cloud.cloudnative-pg.io\n",
        );
        for pg in [cluster("orders", OBJECT_STORE), plugin] {
            assert_eq!(
                verdict("platform", &[("k8s/db/cluster.yaml", &pg)], CNPG_KEY),
                Abstain,
                "{pg}"
            );
        }
    }

    #[test]
    fn an_archive_on_another_definition_or_file_abstains() {
        let pg = cluster("orders", "");
        let overlay = format!(
            "apiVersion: postgresql.cnpg.io/v1\nkind: Cluster\nmetadata:\n  name: orders\nspec:\n{OBJECT_STORE}"
        );
        let files = [
            ("k8s/base/cluster.yaml", pg.as_str()),
            ("k8s/prod/cluster-backup.yaml", overlay.as_str()),
        ];
        assert_eq!(verdict("platform", &files, CNPG_KEY), Abstain);
        let store =
            "apiVersion: barmancloud.cnpg.io/v1\nkind: ObjectStore\nmetadata:\n  name: orders-rw\n";
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            ("k8s/db/store.yaml", store),
        ];
        let rows = verdicts("platform", &files);
        let row = rows.iter().find(|r| r.0 == CNPG_KEY).unwrap();
        assert_eq!(row.1, Abstain);
        assert!(row.2.contains("k8s/db/store.yaml"), "{}", row.2);
        // The same object store for a Cluster of another name.
        let files = [
            ("k8s/db/cluster.yaml", pg.as_str()),
            (
                "k8s/db/store.yaml",
                &store.replace("orders-rw", "billing-rw"),
            ),
        ];
        assert_eq!(verdict("platform", &files, CNPG_KEY), Violates);
    }

    #[test]
    fn an_inactive_local_or_copied_cluster_abstains() {
        for pg in [
            cluster("orders", "  replica:\n    enabled: true\n"),
            cluster("orders", "").replace("instances: 3", "instances: 0"),
            cluster("orders", "").replace(
                "  name: orders\n",
                "  name: orders\n  annotations:\n    cnpg.io/hibernation: \"on\"\n",
            ),
            cluster("orders-clone", ""),
            cluster("orders", "").replace("  name: orders\n", "  name: orders\n  namespace: dev\n"),
            cluster("orders", "  imageName: ghcr.io/acme/postgres:snapshot-16\n"),
        ] {
            assert_eq!(
                verdict("platform", &[("k8s/db/cluster.yaml", &pg)], CNPG_KEY),
                Abstain,
                "{pg}"
            );
        }
        let pg = cluster("orders", "");
        let local = [
            ("deploy/cluster.yaml", pg.as_str()),
            ("deploy/k3d-config.yaml", "servers: 1\n"),
        ];
        assert_eq!(verdict("platform", &local, CNPG_KEY), Abstain);
        let tested = [
            ("deploy/cluster.yaml", pg.as_str()),
            ("deploy/cluster.spec.ts", "load('cluster.yaml');\n"),
        ];
        assert_eq!(verdict("platform", &tested, CNPG_KEY), Abstain);
    }

    #[test]
    fn a_sample_or_test_repository_abstains_and_a_service_twin_is_judged() {
        let pg = cluster("orders", "");
        for repo in ["orders-poc", "e2e-fixtures", "pg-bootcamp"] {
            assert_eq!(
                verdict(repo, &[("k8s/cluster.yaml", &pg)], CNPG_KEY),
                Abstain,
                "{repo}"
            );
        }
        // The owner of the origin remote marks it too.
        let git = "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:acme-sandbox/orders.git\n";
        let files = [("k8s/cluster.yaml", pg.as_str()), (".git/config", git)];
        assert_eq!(verdict("orders", &files, CNPG_KEY), Abstain);
        let git = git.replace("acme-sandbox", "acme");
        let files = [("k8s/cluster.yaml", pg.as_str()), (".git/config", &git)];
        assert_eq!(verdict("orders", &files, CNPG_KEY), Violates);
        for rel in [
            "staging/cluster.yaml",
            "third_party/acme/cluster.yaml",
            "k8s/patches/cluster.yaml",
            "misconfiguration/cluster.yaml",
        ] {
            assert_eq!(verdict("orders", &[(rel, &pg)], CNPG_KEY), Abstain, "{rel}");
        }
    }

    #[test]
    fn origin_owner_and_name_reads_ssh_and_https_remotes() {
        let cfg = |url: &str| {
            format!("[remote \"upstream\"]\n\turl = x/y\n[remote \"origin\"]\n\turl = {url}\n")
        };
        assert_eq!(
            origin_owner_and_name(&cfg("git@github.com:acme/orders.git")),
            ["orders", "acme"]
        );
        assert_eq!(
            origin_owner_and_name(&cfg("https://github.com/acme/orders/")),
            ["orders", "acme"]
        );
        assert!(origin_owner_and_name("[core]\n").is_empty());
    }

    const PROVIDER: &str = "provider \"aws\" {\n  region = \"us-east-1\"\n}\n";

    fn rds(attrs: &str) -> String {
        format!(
            "{PROVIDER}resource \"aws_db_instance\" \"orders\" {{\n  engine = \"postgres\"\n  instance_class = \"db.t3.micro\"\n{attrs}}}\n"
        )
    }

    #[test]
    fn rds_retention_zero_violates_and_a_retained_twin_satisfies() {
        for (attrs, expected) in [
            ("  backup_retention_period = 0\n", Violates),
            ("  backup_retention_period = 7\n", Satisfies),
            ("  backup_retention_period = var.days\n", Abstain),
            ("", Abstain),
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
    fn rds_retention_left_to_the_provider_violates_and_an_authored_twin_satisfies() {
        for (attrs, expected) in [
            ("", Violates),
            ("  backup_retention_period = 0\n", Satisfies),
            ("  backup_retention_period = var.days\n", Satisfies),
        ] {
            let tf = rds(attrs);
            assert_eq!(
                verdict("platform", &[("infra/main.tf", &tf)], RDS_AUTHORED_KEY),
                expected,
                "{attrs:?}"
            );
        }
    }

    #[test]
    fn an_rds_copy_module_rule_input_or_load_test_abstains() {
        for attrs in [
            "  replicate_source_db = \"orders-primary\"\n",
            "  snapshot_identifier = \"snap-1\"\n",
            "  restore_to_point_in_time {\n    use_latest_restorable_time = true\n  }\n",
            "  count = 0\n",
            "  identifier = \"orders-migration\"\n",
        ] {
            let tf = rds(&format!("{attrs}  backup_retention_period = 0\n"));
            for key in [RDS_KEY, RDS_AUTHORED_KEY] {
                assert_eq!(
                    verdict("platform", &[("infra/main.tf", &tf)], key),
                    Abstain,
                    "{attrs:?}"
                );
            }
        }
        let tf = rds("");
        for rel in [
            "modules/db/main.tf",
            "rules/aws/main.tf",
            "loadtest/infra/main.tf",
        ] {
            for key in [RDS_KEY, RDS_AUTHORED_KEY] {
                assert_eq!(verdict("platform", &[(rel, &tf)], key), Abstain, "{rel}");
            }
        }
        // A reusable module: no provider configuration of its own.
        let module =
            "resource \"aws_db_instance\" \"orders\" {\n  backup_retention_period = 0\n}\n";
        assert_eq!(
            verdict("platform", &[("infra/main.tf", module)], RDS_KEY),
            Abstain
        );
    }

    fn cloud_sql(version: &str, backup: &str, attrs: &str) -> String {
        format!(
            "provider \"google\" {{\n  project = \"acme\"\n}}\nresource \"google_sql_database_instance\" \"orders\" {{\n  database_version = {version}\n{attrs}  settings {{\n    tier = \"db-f1-micro\"\n{backup}  }}\n}}\n"
        )
    }

    fn backup_configuration(body: &str) -> String {
        format!("    backup_configuration {{\n      enabled = true\n{body}    }}\n")
    }

    #[test]
    fn cloud_sql_without_pitr_violates_and_an_enabled_twin_satisfies() {
        let pg = "\"POSTGRES_16\"";
        let my = "\"MYSQL_8_0\"";
        for (version, backup, expected) in [
            (pg, String::new(), Violates),
            (pg, backup_configuration(""), Violates),
            (
                pg,
                backup_configuration("      point_in_time_recovery_enabled = false\n"),
                Violates,
            ),
            (
                pg,
                backup_configuration("      point_in_time_recovery_enabled = true\n"),
                Satisfies,
            ),
            (my, backup_configuration(""), Violates),
            (
                my,
                backup_configuration("      binary_log_enabled = true\n"),
                Satisfies,
            ),
            // The PostgreSQL flag does nothing for MySQL.
            (
                my,
                backup_configuration("      point_in_time_recovery_enabled = true\n"),
                Violates,
            ),
        ] {
            let tf = cloud_sql(version, &backup, "");
            assert_eq!(
                verdict("platform", &[("infra/sql.tf", &tf)], CLOUD_SQL_KEY),
                expected,
                "{version} {backup:?}"
            );
        }
    }

    #[test]
    fn cloud_sql_with_an_expression_a_copy_or_sql_server_abstains() {
        let pg = "\"POSTGRES_16\"";
        for (version, backup, attrs) in [
            ("var.version", String::new(), ""),
            ("\"SQLSERVER_2019_STANDARD\"", String::new(), ""),
            (
                pg,
                backup_configuration("      point_in_time_recovery_enabled = var.pitr\n"),
                "",
            ),
            (
                pg,
                "    dynamic \"backup_configuration\" {\n      for_each = var.backups\n      content {\n        enabled = true\n      }\n    }\n".into(),
                "",
            ),
            (pg, String::new(), "  master_instance_name = \"orders-primary\"\n"),
            (pg, String::new(), "  clone {\n    source_instance_name = \"orders\"\n  }\n"),
            (pg, String::new(), "  name = \"orders-replica\"\n"),
        ] {
            let tf = cloud_sql(version, &backup, attrs);
            assert_eq!(
                verdict("platform", &[("infra/sql.tf", &tf)], CLOUD_SQL_KEY),
                Abstain,
                "{version} {backup:?} {attrs:?}"
            );
        }
    }

    fn statefulset(image: &str, extra: &str) -> String {
        format!(
            "apiVersion: apps/v1\nkind: StatefulSet\nmetadata:\n  name: db\nspec:\n  replicas: 1\n  serviceName: db\n  template:\n    spec:\n      containers:\n        - name: db\n          image: {image}\n  volumeClaimTemplates:\n    - metadata:\n        name: data\n      spec:\n        resources:\n          requests:\n            storage: 10Gi\n{extra}"
        )
    }

    #[test]
    fn a_database_statefulset_with_no_archiver_violates_and_a_twin_with_one_abstains() {
        let sts = statefulset("docker.io/library/mariadb:11", "");
        let files = [("k8s/db.yaml", sts.as_str())];
        assert_eq!(verdict("platform", &files, STATEFULSET_KEY), Violates);
        // A dump tool restores to the moment it ran: the fact stays decided.
        let dump = "#!/bin/sh\nmysqldump --all-databases > /dump.sql\n";
        let files = [("k8s/db.yaml", sts.as_str()), ("ops/dump.sh", dump)];
        assert_eq!(verdict("platform", &files, STATEFULSET_KEY), Violates);
        let cnf = "[mysqld]\nlog_bin = /var/lib/mysql/binlog\n";
        let notes = "# Orders\n\nThe primary ships its WAL with wal-g.\n";
        for (rel, text) in [("k8s/my.cnf", cnf), ("README.md", notes)] {
            let files = [("k8s/db.yaml", sts.as_str()), (rel, text)];
            let rows = verdicts("platform", &files);
            let row = rows.iter().find(|r| r.0 == STATEFULSET_KEY).unwrap();
            assert_eq!(row.1, Abstain, "{rel}");
            assert!(row.2.contains(rel), "{}", row.2);
        }
        // A document store has no WAL archive to ask about.
        let mongo = statefulset("mongo:7", "");
        assert!(verdicts("platform", &[("k8s/db.yaml", &mongo)]).is_empty());
    }

    #[test]
    fn a_database_statefulset_parked_ephemeral_or_beside_a_cluster_abstains() {
        let ephemeral = statefulset("postgres:16", "").replace("  volumeClaimTemplates:", "  x:");
        let parked = statefulset("postgres:16", "").replace("replicas: 1", "replicas: 0");
        for sts in [ephemeral, parked] {
            assert_eq!(
                verdict("platform", &[("k8s/db.yaml", &sts)], STATEFULSET_KEY),
                Abstain,
                "{sts}"
            );
        }
        let sts = statefulset("postgres:16", "");
        let pg = cluster("orders", "");
        let files = [("k8s/db.yaml", sts.as_str()), ("k8s/cluster.yaml", &pg)];
        assert_eq!(verdict("platform", &files, STATEFULSET_KEY), Abstain);
        let files = [("k8s/db.yaml", sts.as_str()), ("cnpg/cluster.yaml", &pg)];
        assert_eq!(verdict("platform", &files, STATEFULSET_KEY), Violates);
    }
}
