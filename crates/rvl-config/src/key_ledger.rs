//! A scan's `no_spec_keys` names the unjudged keys ONE repo happened to
//! contain. That is a sample: a key no scanned repo used never shows up, and a
//! key a retriever emits purely as supporting evidence looks like a gap
//! forever. This ledger is the repo-independent version. Every emitted
//! `(format, key)` is declared here once, with what the factory is expected to
//! do about it:
//!
//!   * [`Intent::Judged`] — a spec is wanted. Until the loaded artifact
//!     carries one, the key is in the MINT QUEUE.
//!   * [`Intent::VocabularyOnly`] — emitted as a fact that other keys or the
//!     provenance chain rely on, and deliberately never judged. The reason is
//!     mandatory, so "nobody got to it" cannot hide behind the marker.
//!
//! Whether a judged key HAS a spec is not recorded here. Specs ship in the
//! signed artifact, not in this repo, so a static copy would drift;
//! [`mint_queue`] answers it against the artifact actually
//! loaded.
//!
//! The ledger cannot silently fall behind the retrievers: every packet
//! constructor names its key through [`declared`], which fails debug builds
//! (and so every retriever test) on an undeclared key, and the tests below
//! fail on a constructor that bypasses it or an entry nothing emits.

use rvl_core::authoring::{self, KeysOn, Routing};
use rvl_spec::SpecCache;
use serde::Serialize;

/// What the factory is expected to do about an emitted key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intent {
    /// A spec is wanted for this key.
    Judged,
    /// Vocabulary only, not judged. Carries the reason.
    VocabularyOnly(&'static str),
}

/// One `(format, key)` identity a retriever emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmittedKey {
    pub format: &'static str,
    pub key: &'static str,
    pub intent: Intent,
}

const fn judged(format: &'static str, key: &'static str) -> EmittedKey {
    EmittedKey {
        format,
        key,
        intent: Intent::Judged,
    }
}

const fn vocabulary_only(
    format: &'static str,
    key: &'static str,
    reason: &'static str,
) -> EmittedKey {
    EmittedKey {
        format,
        key,
        intent: Intent::VocabularyOnly(reason),
    }
}

/// Every key the registered retrievers emit, sorted by (format, key).
pub const EMITTED_KEYS: &[EmittedKey] = &[
    judged("alertmanager", "inhibit_rules"),
    judged("alertmanager", "route.group_by"),
    judged("alertmanager", "route.group_interval"),
    judged("alertmanager", "route.group_wait"),
    judged("alertmanager", "route.receiver"),
    judged("alertmanager", "route.repeat_interval"),
    judged("argo-cd", "application.ignoreDifferences"),
    judged("argo-cd", "application.project"),
    judged("argo-cd", "application.revisionHistoryLimit"),
    vocabulary_only(
        "argo-cd",
        "application.syncPolicy.automated",
        "a supporting fact for application.syncPolicy.automated.enabled, .prune and .selfHeal, which exist only where it is set; not judged on its own",
    ),
    judged("argo-cd", "application.syncPolicy.automated.enabled"),
    judged("argo-cd", "application.syncPolicy.automated.prune"),
    judged("argo-cd", "application.syncPolicy.automated.selfHeal"),
    judged("argo-cd", "application.targetRevision.shape"),
    judged("argo-rollouts", "analysistemplate.metrics.count"),
    judged(
        "argo-rollouts",
        "analysistemplate.metrics.without-condition",
    ),
    judged("argo-rollouts", "rollout.analysis"),
    judged("argo-rollouts", "rollout.canary.steps.count"),
    judged("argo-rollouts", "rollout.strategy"),
    judged("cnpg", "cluster.backup.in-repository"),
    judged("cnpg", "cluster.backup.method"),
    judged("cnpg", "cluster.backup.retentionPolicy"),
    judged("cnpg", "cluster.backup.schedule-active"),
    judged("cnpg", "cluster.backup.wal-archive-in-repository"),
    judged("cnpg", "cluster.backup.wal-archiving"),
    judged("cnpg", "scheduledbackup.schedule"),
    judged("cnpg", "scheduledbackup.suspend"),
    judged("dep-manifests", "cargo_toml.package.edition"),
    judged(
        "dep-manifests",
        "cargo_toml.workspace_dependencies.loosest_pin",
    ),
    judged("dep-manifests", "dockerfile.base_image_pin"),
    judged("dep-manifests", "dockerfile.final_stage_user"),
    judged("dep-manifests", "go_mod.go"),
    judged("dep-manifests", "go_mod.replace.count"),
    judged("dep-manifests", "go_mod.toolchain"),
    judged("dep-manifests", "package_json.engines.node"),
    judged("dep-manifests", "package_json.overrides.count"),
    judged("dep-manifests", "package_json.package_manager.pin"),
    judged("dep-manifests", "pyproject.dependencies.loosest_pin"),
    judged("dep-manifests", "pyproject.requires_python"),
    judged("dep-manifests", "requirements_txt.loosest_pin"),
    judged("flux", "gitrepository.interval"),
    judged("flux", "gitrepository.ref.shape"),
    judged("flux", "helmrelease.driftDetection.mode"),
    judged("flux", "helmrelease.install.remediation.retries"),
    judged("flux", "helmrelease.interval"),
    judged("flux", "helmrelease.maxHistory"),
    judged("flux", "helmrelease.timeout"),
    judged("flux", "helmrelease.upgrade.remediation.retries"),
    judged("flux", "helmrepository.interval"),
    judged("flux", "kustomization.interval"),
    judged("flux", "kustomization.prune"),
    judged("flux", "kustomization.timeout"),
    judged("flux", "kustomization.wait"),
    judged("gatekeeper", "constraint.enforcementAction"),
    judged("github-actions", "credential.static-cloud-key"),
    judged("github-actions", "job.continue-on-error"),
    vocabulary_only(
        "github-actions",
        "job.deploy-class",
        "a guard predicate: what a deploy job deploys, a service or infrastructure",
    ),
    judged("github-actions", "job.post-deploy-check"),
    vocabulary_only(
        "github-actions",
        "job.publishes_image",
        "a guard predicate: what the job is, for a conditional spec to ask about",
    ),
    judged("github-actions", "job.release_supply_chain"),
    judged("github-actions", "job.timeout-minutes"),
    judged("github-actions", "job.uses.ref"),
    judged("github-actions", "step.uses.ref"),
    judged("github-actions", "workflow.concurrency"),
    vocabulary_only(
        "github-actions",
        "workflow.publishes_image",
        "a guard predicate: true when any job in the workflow publishes an image",
    ),
    vocabulary_only(
        "github-actions",
        "workflow.triggers",
        "a guard predicate: the events that start the workflow",
    ),
    judged("gitlab-ci", "job.allow_failure"),
    vocabulary_only(
        "gitlab-ci",
        "job.deploy-class",
        "a guard predicate: what a deploy job deploys, a service or infrastructure",
    ),
    judged("gitlab-ci", "job.post-deploy-check"),
    judged("gitlab-ci", "job.retry"),
    judged("kubernetes", "autoscaler.bounds-equal"),
    judged("kubernetes", "autoscaler.floor-of-one"),
    judged("kubernetes", "container.image-pull-policy"),
    judged("kubernetes", "container.image.pin"),
    judged("kubernetes", "container.image.tag-mutable"),
    judged("kubernetes", "container.liveness-probe"),
    vocabulary_only(
        "kubernetes",
        "container.liveness-probe.http-get.path",
        "a join fact: the path the liveness probe requests, matched to the route handler that serves it",
    ),
    judged("kubernetes", "container.readiness-probe"),
    judged("kubernetes", "container.resources.limits.cpu"),
    judged("kubernetes", "container.resources.limits.memory"),
    judged("kubernetes", "container.resources.requests.cpu"),
    judged("kubernetes", "container.resources.requests.memory"),
    judged("kubernetes", "container.run-as-user-class"),
    vocabulary_only(
        "kubernetes",
        "container.security-context",
        "a supporting fact for container.run-as-user-class, the value half of the same block; not judged on its own",
    ),
    judged("kubernetes", "container.startup-probe"),
    judged("kubernetes", "hpa.max-replicas"),
    judged("kubernetes", "hpa.min-replicas"),
    judged("kubernetes", "hpa.scale-down-stabilization"),
    judged("kubernetes", "hpa.utilization-unrequested"),
    judged("kubernetes", "pdb.max-unavailable"),
    judged("kubernetes", "pdb.min-available"),
    judged("kubernetes", "pod.anti-affinity"),
    judged("kubernetes", "pod.priority-class-name"),
    judged("kubernetes", "pod.security-context"),
    judged("kubernetes", "pod.spread.zone"),
    judged("kubernetes", "pod.termination-grace-period-seconds"),
    judged("kubernetes", "pod.topology-spread-constraints"),
    judged("kubernetes", "pod.zone-pin.count"),
    vocabulary_only(
        "kubernetes",
        "rbac.binding.role-ref",
        "a guard predicate: the kind and name of the role a binding grants",
    ),
    judged("kubernetes", "rbac.binding.subject-kinds"),
    vocabulary_only(
        "kubernetes",
        "rbac.role.bound-to-service-account",
        "a guard predicate: a binding of the repository grants the role to a ServiceAccount",
    ),
    judged("kubernetes", "rbac.role.wildcard"),
    judged("kubernetes", "scaledobject.cooldown-period"),
    judged("kubernetes", "workload.database.backup-tool"),
    judged("kubernetes", "workload.database.wal-archive-tool"),
    vocabulary_only(
        "kubernetes",
        "workload.hpa_target",
        "a guard predicate: whether a HorizontalPodAutoscaler of the repository targets the workload",
    ),
    judged("kubernetes", "workload.pdb-coverage"),
    judged("kubernetes", "workload.replicas"),
    judged("kubernetes", "workload.revision-history-limit"),
    vocabulary_only(
        "kubernetes",
        "workload.routed_or_protected",
        "a guard predicate: whether traffic is routed to the workload or a PodDisruptionBudget selects it",
    ),
    judged("kubernetes", "workload.strategy.max-surge"),
    judged("kubernetes", "workload.strategy.max-unavailable"),
    vocabulary_only(
        "kubernetes",
        "workload.strategy.type",
        "a supporting fact for workload.strategy.max-surge and .max-unavailable, which exist only for a RollingUpdate; not judged on its own",
    ),
    judged("kyverno", "rule.validate.failureAction"),
    judged("loki", "limits_config.retention_period-effective"),
    judged("loki", "table_manager.retention_period-effective"),
    vocabulary_only(
        "prometheus-rules",
        "file.rule_pack_path",
        "a guard predicate: the rule file's path names a skill package or a template to copy",
    ),
    judged("prometheus-rules", "group.interval"),
    vocabulary_only(
        "prometheus-rules",
        "repo.alertmanager.disabled",
        "a guard predicate: a Helm values file of the repository sets alertmanager.enabled to false",
    ),
    vocabulary_only(
        "prometheus-rules",
        "repo.alertmanager.mentions_runbook",
        "a guard predicate: an Alertmanager config or notification template of the repository mentions a runbook",
    ),
    vocabulary_only(
        "prometheus-rules",
        "repo.alertmanager.paging_receiver",
        "a guard predicate: whether the repository's receivers can page (yes, webhook_only, no, none_declared)",
    ),
    vocabulary_only(
        "prometheus-rules",
        "rule.annotations.link_like",
        "a guard predicate: an annotation of the rule names or holds a link",
    ),
    judged("prometheus-rules", "rule.annotations.runbook"),
    judged("prometheus-rules", "rule.annotations.runbook.target"),
    judged("prometheus-rules", "rule.expr"),
    judged("prometheus-rules", "rule.for"),
    vocabulary_only(
        "prometheus-rules",
        "rule.group.upstream_mixin",
        "a guard predicate: the rule's group name is one of an upstream monitoring mixin",
    ),
    vocabulary_only(
        "prometheus-rules",
        "rule.kustomize_patched",
        "a guard predicate: a kustomize patch targets the PrometheusRule the rule is in",
    ),
    judged("prometheus-rules", "rule.labels.severity"),
    vocabulary_only(
        "prometheus-rules",
        "rule.name_unique",
        "a guard predicate: false when another rule of the group has the same alert name",
    ),
    judged("prometheus-rules", "slo.alerting.page_alert"),
    judged("prometheus-rules", "slo.alerting.ticket_alert"),
    judged("prometheus-rules", "slo.objective"),
    judged("prometheus-rules", "slo.time_window"),
    judged("terraform", "autoscaler.bounds-equal"),
    judged("terraform", "autoscaler.floor-of-one"),
    judged("terraform", "module.pin-class"),
    vocabulary_only(
        "terraform",
        "module.source",
        "the raw source identity; module.source-class is its judgeable shape",
    ),
    judged("terraform", "module.source-class"),
    vocabulary_only(
        "terraform",
        "module.version-pin",
        "the raw version constraint or ref; module.pin-class is its judgeable shape",
    ),
    judged("terraform", "provider.version-constraint"),
    judged(
        "terraform",
        "resource.aws_cloudwatch_log_group.retention_in_days",
    ),
    judged("terraform", "resource.aws_db_instance.automated-backups"),
    judged(
        "terraform",
        "resource.aws_db_instance.backup_retention_period",
    ),
    judged(
        "terraform",
        "resource.aws_db_instance.backup_retention_period.authored",
    ),
    judged("terraform", "resource.aws_db_instance.multi_az"),
    judged("terraform", "resource.aws_db_instance.point-in-time-recovery"),
    vocabulary_only(
        "terraform",
        "resource.aws_iam.policy-use",
        "a guard predicate: what the policy is granted to, or what refers to a policy document",
    ),
    judged("terraform", "resource.aws_iam.statement-wildcard"),
    judged("terraform", "resource.aws_iam_access_key.declared"),
    judged("terraform", "resource.aws_iam_access_key.static-credential"),
    judged(
        "terraform",
        "resource.aws_rds_cluster.backup_retention_period",
    ),
    judged(
        "terraform",
        "resource.azurerm_log_analytics_workspace.retention_in_days",
    ),
    judged(
        "terraform",
        "resource.google_container_cluster.location-shape",
    ),
    judged(
        "terraform",
        "resource.google_container_node_pool.node-identity",
    ),
    judged(
        "terraform",
        "resource.google_container_node_pool.node_locations-count",
    ),
    vocabulary_only(
        "terraform",
        "resource.google_container_node_pool.workload-identity",
        "a guard predicate: a file of the node pool's module sets up Workload Identity",
    ),
    vocabulary_only(
        "terraform",
        "resource.google_iam.member-kind",
        "a guard predicate: the kind of member an IAM grant names",
    ),
    judged("terraform", "resource.google_iam.role-class"),
    judged(
        "terraform",
        "resource.google_logging_billing_account_bucket_config.retention_days",
    ),
    judged(
        "terraform",
        "resource.google_logging_folder_bucket_config.retention_days",
    ),
    judged(
        "terraform",
        "resource.google_logging_organization_bucket_config.retention_days",
    ),
    judged(
        "terraform",
        "resource.google_logging_project_bucket_config.retention_days",
    ),
    judged("terraform", "resource.google_service_account_key.declared"),
    judged(
        "terraform",
        "resource.google_service_account_key.static-credential",
    ),
    judged(
        "terraform",
        "resource.google_sql_database_instance.automated-backups",
    ),
    judged(
        "terraform",
        "resource.google_sql_database_instance.backup_configuration.enabled",
    ),
    judged(
        "terraform",
        "resource.google_sql_database_instance.backup_configuration.point_in_time_recovery_enabled",
    ),
    judged(
        "terraform",
        "resource.google_sql_database_instance.point-in-time-recovery",
    ),
    judged(
        "terraform",
        "resource.google_sql_database_instance.settings.availability_type",
    ),
    judged("terraform", "resource.lifecycle.prevent_destroy"),
    judged("terraform", "terraform.backend"),
    vocabulary_only(
        "terraform",
        "terraform.module-kind",
        "root, reusable or indeterminate; terraform.root-backend is the judgeable fact it gates",
    ),
    judged("terraform", "terraform.required_version"),
    judged("terraform", "terraform.root-backend"),
];

/// The ledger entry for one emitted identity.
pub fn lookup(format: &str, key: &str) -> Option<&'static EmittedKey> {
    EMITTED_KEYS
        .iter()
        .find(|e| e.format == format && e.key == key)
}

/// The key of a packet under construction. Every retriever names its keys
/// through here, so a key missing from [`EMITTED_KEYS`] fails debug builds at
/// the point of emission. Release builds emit it unchanged: an undeclared key
/// is an authoring bug, never a reason to fail a user's scan.
pub(crate) fn declared(format: &str, key: &str) -> String {
    debug_assert!(
        lookup(format, key).is_some(),
        "config key `{format} {key}` is emitted but not declared in key_ledger::EMITTED_KEYS; \
         declare it as judged (it joins the mint queue) or as vocabulary only (with a reason)"
    );
    key.to_string()
}

/// Where one emitted key stands against a loaded spec artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyState {
    /// The artifact carries a spec for it.
    Specced,
    /// A spec is wanted and the artifact has none.
    MintQueue,
    /// Deliberately not judged.
    VocabularyOnly,
}

/// A spec in the artifact wins over the marker: a key somebody judged after
/// all is judged, and its ledger entry is what needs the update.
fn classify(entry: &EmittedKey, specs: &SpecCache) -> KeyState {
    if specs.config_key(entry.format, entry.key).is_some() {
        return KeyState::Specced;
    }
    match entry.intent {
        Intent::Judged => KeyState::MintQueue,
        Intent::VocabularyOnly(_) => KeyState::VocabularyOnly,
    }
}

/// One row of the [`MintQueue`] report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyRow {
    pub format: &'static str,
    pub key: &'static str,
    pub state: KeyState,
    /// Why the key is not judged; empty unless `state` is `vocabulary_only`.
    pub reason: &'static str,
    /// Where the key is authored; present only when `state` is `mint_queue`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub routing: Option<Routing>,
}

/// The whole ledger classified against one artifact.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MintQueue {
    pub emitted: usize,
    pub specced: usize,
    pub mint_queue: usize,
    pub vocabulary_only: usize,
    /// One row per ledger entry, in ledger order.
    pub keys: Vec<KeyRow>,
}

/// Classify every emitted key against `specs`. With an empty cache every
/// judged key is in the queue, which is the true statement about a machine
/// with no artifact installed.
pub fn mint_queue(specs: &SpecCache) -> MintQueue {
    let mut out = MintQueue {
        emitted: EMITTED_KEYS.len(),
        ..Default::default()
    };
    for e in EMITTED_KEYS {
        let state = classify(e, specs);
        let reason = match (state, e.intent) {
            (KeyState::VocabularyOnly, Intent::VocabularyOnly(r)) => r,
            _ => "",
        };
        match state {
            KeyState::Specced => out.specced += 1,
            KeyState::MintQueue => out.mint_queue += 1,
            KeyState::VocabularyOnly => out.vocabulary_only += 1,
        }
        out.keys.push(KeyRow {
            format: e.format,
            key: e.key,
            state,
            reason,
            // A ledger key passes both gates by what the ledger is: a
            // retriever emits it from one file, and it is a key of a public
            // format that every repository using the format has.
            routing: (state == KeyState::MintQueue)
                .then(|| authoring::route(KeysOn::ConfigKey, true, true)),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rvl_spec::{ConfigExpect, ConfigKeySpec, SpecFile};

    /// The retriever sources, with their test modules cut off.
    fn retriever_sources() -> Vec<(&'static str, &'static str)> {
        [
            ("alertmanager.rs", include_str!("alertmanager.rs")),
            ("argo_flux.rs", include_str!("argo_flux.rs")),
            ("backups.rs", include_str!("backups.rs")),
            ("dep_manifests.rs", include_str!("dep_manifests.rs")),
            ("deploy_check.rs", include_str!("deploy_check.rs")),
            ("github_actions.rs", include_str!("github_actions.rs")),
            ("gitlab_ci.rs", include_str!("gitlab_ci.rs")),
            (
                "kubernetes/autoscaling.rs",
                include_str!("kubernetes/autoscaling.rs"),
            ),
            ("kubernetes/helm.rs", include_str!("kubernetes/helm.rs")),
            (
                "kubernetes/kustomize.rs",
                include_str!("kubernetes/kustomize.rs"),
            ),
            (
                "kubernetes/manifest.rs",
                include_str!("kubernetes/manifest.rs"),
            ),
            ("kubernetes/mod.rs", include_str!("kubernetes/mod.rs")),
            ("kubernetes/rbac.rs", include_str!("kubernetes/rbac.rs")),
            (
                "kubernetes/redundancy.rs",
                include_str!("kubernetes/redundancy.rs"),
            ),
            (
                "kubernetes/release.rs",
                include_str!("kubernetes/release.rs"),
            ),
            (
                "kubernetes/workload_abstain.rs",
                include_str!("kubernetes/workload_abstain.rs"),
            ),
            ("loki.rs", include_str!("loki.rs")),
            ("operators.rs", include_str!("operators.rs")),
            ("prometheus.rs", include_str!("prometheus.rs")),
            ("recovery.rs", include_str!("recovery.rs")),
            ("terraform.rs", include_str!("terraform.rs")),
        ]
        .into_iter()
        .map(|(name, src)| (name, src.split("#[cfg(test)]").next().unwrap_or(src)))
        .collect()
    }

    fn specs_for(keys: &[(&str, &str)]) -> SpecCache {
        SpecCache::from_file(SpecFile {
            config_keys: keys
                .iter()
                .map(|(format, key)| ConfigKeySpec {
                    format: format.to_string(),
                    key: key.to_string(),
                    expect: ConfigExpect::Present,
                    confidence: 0.9,
                    rationale: String::new(),
                    control: String::new(),
                    severity: String::new(),
                    fix: String::new(),
                    gate: String::new(),
                })
                .collect(),
            ..Default::default()
        })
    }

    #[test]
    fn ledger_is_sorted_and_has_no_duplicates() {
        for w in EMITTED_KEYS.windows(2) {
            assert!(
                (w[0].format, w[0].key) < (w[1].format, w[1].key),
                "{} {} must sort strictly before {} {}",
                w[0].format,
                w[0].key,
                w[1].format,
                w[1].key
            );
        }
    }

    #[test]
    fn every_vocabulary_only_marker_gives_a_reason() {
        for e in EMITTED_KEYS {
            if let Intent::VocabularyOnly(reason) = e.intent {
                assert!(
                    !reason.trim().is_empty(),
                    "{} {} is marked vocabulary only with no reason",
                    e.format,
                    e.key
                );
            }
        }
    }

    /// The emission half of the gate: a packet constructor that writes
    /// `key: key.to_string()` skips the ledger check, and a key added through
    /// it would never be asked for a declaration.
    #[test]
    fn every_packet_constructor_names_its_key_through_the_ledger() {
        let mut constructors = 0;
        for (name, src) in retriever_sources() {
            for (i, line) in src.lines().enumerate() {
                // A struct-field initializer, not a `key: &str` parameter.
                let field = line.trim_start();
                if !field.starts_with("key: ") || field.starts_with("key: &") {
                    continue;
                }
                constructors += 1;
                assert!(
                    line.contains("key_ledger::declared("),
                    "{name}:{}: a packet key must go through key_ledger::declared(): {}",
                    i + 1,
                    line.trim()
                );
            }
        }
        assert!(
            constructors >= 8,
            "found only {constructors} packet constructors; the guard no longer sees them"
        );
    }

    /// The stale half: an entry nothing emits would sit in the mint queue
    /// asking for a spec that could never fire.
    #[test]
    fn every_ledger_key_is_named_by_a_retriever() {
        let sources = retriever_sources();
        for e in EMITTED_KEYS {
            let literal = format!("\"{}\"", e.key);
            assert!(
                sources.iter().any(|(_, src)| src.contains(&literal)),
                "{} {} is in the ledger but no retriever names it",
                e.format,
                e.key
            );
        }
    }

    #[test]
    fn every_ledger_format_belongs_to_a_registered_retriever() {
        // argo-flux and operator-crs are each one retriever emitting under
        // several tool identities.
        let mut formats: Vec<&str> = crate::registry()
            .iter()
            .map(|r| r.format_id())
            .filter(|f| !matches!(*f, "argo-flux" | "operator-crs"))
            .collect();
        formats.extend([
            "argo-cd",
            "argo-rollouts",
            "flux",
            "cnpg",
            "kyverno",
            "gatekeeper",
        ]);
        for e in EMITTED_KEYS {
            assert!(
                formats.contains(&e.format),
                "{} {} names a format no retriever emits",
                e.format,
                e.key
            );
        }
    }

    /// The check is a `debug_assert!`, so only a debug build can panic here.
    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "not declared in key_ledger::EMITTED_KEYS")]
    fn an_undeclared_key_fails_at_the_point_of_emission() {
        declared("github-actions", "job.not-in-the-ledger");
    }

    /// The release half: an undeclared key is an authoring bug, never a
    /// reason to fail a user's scan, so the key is emitted unchanged.
    #[cfg(not(debug_assertions))]
    #[test]
    fn a_release_build_emits_an_undeclared_key_unchanged() {
        assert_eq!(
            declared("github-actions", "job.not-in-the-ledger"),
            "job.not-in-the-ledger"
        );
    }

    #[test]
    fn classify_splits_specced_queued_and_vocabulary_only() {
        let specs = specs_for(&[("github-actions", "job.timeout-minutes")]);
        let state = |format, key| classify(lookup(format, key).unwrap(), &specs);
        assert_eq!(
            state("github-actions", "job.timeout-minutes"),
            KeyState::Specced
        );
        assert_eq!(
            state("github-actions", "workflow.concurrency"),
            KeyState::MintQueue
        );
        assert_eq!(
            state("terraform", "module.source"),
            KeyState::VocabularyOnly
        );
    }

    #[test]
    fn a_spec_outranks_the_vocabulary_only_marker() {
        let specs = specs_for(&[("terraform", "module.source")]);
        let entry = lookup("terraform", "module.source").unwrap();
        assert_eq!(classify(entry, &specs), KeyState::Specced);
    }

    #[test]
    fn mint_queue_accounts_for_every_emitted_key() {
        let specs = specs_for(&[
            ("github-actions", "job.timeout-minutes"),
            ("kubernetes", "workload.replicas"),
            // A spec for a key no retriever emits is not the ledger's to count.
            ("github-actions", "job.never-emitted"),
        ]);
        let q = mint_queue(&specs);
        assert_eq!(q.emitted, EMITTED_KEYS.len());
        assert_eq!(q.keys.len(), q.emitted);
        assert_eq!(q.specced, 2);
        // Three terraform raw-identity keys, twenty guard predicates, the
        // liveness probe path, and three supporting facts.
        assert_eq!(q.vocabulary_only, 27);
        assert_eq!(q.specced + q.mint_queue + q.vocabulary_only, q.emitted);
        let row = q.keys.iter().find(|r| r.key == "module.version-pin");
        assert!(
            row.is_some_and(|r| r.state == KeyState::VocabularyOnly && !r.reason.is_empty()),
            "{row:?}"
        );
    }

    #[test]
    fn an_empty_artifact_queues_every_judged_key() {
        let q = mint_queue(&SpecCache::default());
        assert_eq!(q.specced, 0);
        assert_eq!(q.mint_queue + q.vocabulary_only, q.emitted);
    }

    #[test]
    fn the_least_privilege_facts_await_a_spec() {
        let q = mint_queue(&SpecCache::default());
        for key in [
            "resource.google_service_account_key.declared",
            "resource.aws_iam_access_key.declared",
            "resource.google_iam.role-class",
            "resource.aws_iam.statement-wildcard",
            "resource.google_container_node_pool.node-identity",
        ] {
            let row = q
                .keys
                .iter()
                .find(|r| r.format == "terraform" && r.key == key)
                .unwrap_or_else(|| panic!("terraform {key} is not in the ledger"));
            assert_eq!(row.state, KeyState::MintQueue, "{row:?}");
        }
    }

    // A ledger key is emitted by a retriever from one file, and it is a key
    // of a public format, so a key awaiting a spec passes both gates and goes
    // to the config key lane. A key that is specced or not judged is not
    // waiting for a route.
    #[test]
    fn every_key_awaiting_a_spec_is_routed_to_the_config_key_lane() {
        use rvl_core::authoring::{Lane, Quadrant};
        let q = mint_queue(&specs_for(&[("github-actions", "job.timeout-minutes")]));
        for row in &q.keys {
            match row.state {
                KeyState::MintQueue => {
                    let r = row.routing.unwrap_or_else(|| panic!("{row:?}"));
                    assert_eq!(r.quadrant, Quadrant::DeterministicTransferable);
                    assert_eq!(r.lane, Lane::ConfigKeySpec);
                }
                _ => assert_eq!(row.routing, None, "{row:?}"),
            }
        }
    }
}
