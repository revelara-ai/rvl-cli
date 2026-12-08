//! RC-052 golden-signal monitoring facts and verdict: whether a deployed
//! service that emits metrics has any alert declared on them.
//!
//! RETRIEVAL ([`golden_signals`]) records presence only, as repo-relative
//! paths, in its own walk of the tree:
//!
//! - `deploy_k8s`: a Helm chart (`Chart.yaml`) or a Kubernetes workload
//!   (`Deployment`, `StatefulSet`, `DaemonSet`) in a production path. A
//!   Dockerfile or a Procfile does not count: the rule is about a service
//!   that runs in a cluster, where alerting is declared as config.
//! - `metrics_sources`: service source files ([`in_service_code`], not a
//!   test file) that import or call a metrics library. A dependency manifest
//!   that names one is not evidence that the service exports anything.
//! - `alerting_files`: config files, in any directory the walk reads, that
//!   declare or mention alerting of any kind. The list is wide on purpose:
//!   any hit makes the rule abstain.
//! - `sample_repository`: the token of the scanned root's own name that
//!   marks the repository as sample material
//!   ([`non_production::root_token`]).
//!
//! JUDGEMENT ([`evaluate`]) is one expectation: `alerting_files` is not
//! empty, guarded by `repo_kind` = `service`, `deploy_k8s` present and
//! `metrics_sources` not empty. It violates only when the guard holds, the
//! walk was complete and no config file mentions alerting. Any alerting file
//! abstains rather than satisfies: which signals its rules cover is not read.
//!
//! Privacy: the facts are paths and a token, never source text.

use crate::error_reporting::MAX_PATHS;
use crate::inventory::{read_capped, rel, SKIP_DIRS};
use crate::repo_kind::{in_service_code, is_source, is_test_source, k8s_workload};
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

/// What the tree shows about a service's metrics and the alerts on them
/// (RC-052): repo-relative paths, sorted, at most [`MAX_PATHS`] per list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoldenSignalsFacts {
    /// Helm charts and Kubernetes workload manifests in a production path.
    #[serde(default)]
    pub deploy_k8s: Vec<String>,
    /// Service source files that use a metrics library.
    #[serde(default)]
    pub metrics_sources: Vec<String>,
    /// Config files that declare or mention alerting.
    #[serde(default)]
    pub alerting_files: Vec<String>,
    /// The token of the root directory's name that marks the repository as
    /// sample material, if any.
    #[serde(default)]
    pub sample_repository: Option<String>,
}

/// Directory names, lowercased, whose manifests deploy a benchmark rig and
/// not the service, on top of the shared non-production path tokens
/// ([`non_production::path_token`]).
const BENCH_DIRS: &[&str] = &["bench"];

/// What a source file says when it uses a metrics library: Prometheus client
/// libraries and their HTTP handlers (Go, Python, Node, .NET, Rust),
/// Micrometer, OpenTelemetry metrics APIs and exporters, and the
/// web-framework Prometheus exporters. Matched as substrings, case-sensitive.
const METRICS_MARKERS: &[&str] = &[
    "prometheus/client_golang",
    "promhttp.",
    "promauto.",
    "prometheus_client",
    "prom-client",
    "io.micrometer",
    "prometheus-net",
    "using Prometheus;",
    "metrics_exporter_prometheus",
    "go.opentelemetry.io/otel/metric",
    "go.opentelemetry.io/otel/sdk/metric",
    "go.opentelemetry.io/otel/exporters/prometheus",
    "opentelemetry.metrics",
    "opentelemetry.sdk.metrics",
    "opentelemetry.exporter.prometheus",
    "@opentelemetry/sdk-metrics",
    "@opentelemetry/exporter-prometheus",
    "io.opentelemetry.api.metrics",
    "io.opentelemetry.sdk.metrics",
    "opentelemetry::metrics",
    "opentelemetry_sdk::metrics",
    "opentelemetry_prometheus",
    "OpenTelemetry.Metrics",
    "prometheus_fastapi_instrumentator",
    "prometheus_flask_exporter",
    "django_prometheus",
    "starlette_exporter",
    "express-prom-bundle",
    "@willsoto/nestjs-prometheus",
    "go-gin-prometheus",
    "ginprom",
    "echoprometheus",
    "fiberprometheus",
    "go-grpc-prometheus",
    "grpc_prometheus",
    "actix_web_prom",
    "axum_prometheus",
];

/// The Rust `prometheus` crate: its path followed by one of these items.
const RUST_PROMETHEUS_ITEMS: &[&str] =
    &["register", "Registry", "Encoder", "IntCounter", "Histogram"];

/// Extensions, lowercased, of the config files alerting is declared in:
/// YAML, Helm templates, Terraform and HCL, JSON, jsonnet, TOML, Prometheus
/// `.rules` files, CUE, and Grafana Agent and Alloy configs.
const ALERTING_EXTS: &[&str] = &[
    "yaml",
    "yml",
    "tpl",
    "tf",
    "json",
    "jsonnet",
    "libsonnet",
    "toml",
    "rules",
    "hcl",
    "cue",
    "river",
    "alloy",
];

/// What an alerting config says, lowercased, matched as substrings: alert
/// rule kinds and files of Prometheus, Alertmanager and VictoriaMetrics,
/// alert resources of Datadog, CloudWatch, Azure, New Relic, Grafana and
/// Sentry, paging services, and SLO burn-rate alerts. Each separator
/// variant of a name is listed.
const ALERTING_MARKERS: &[&str] = &[
    "prometheusrule",
    "alertmanager",
    "alertrule",
    "alert-rule",
    "alert_rule",
    "alert rule",
    "alertingrule",
    "alerting-rule",
    "alerting_rule",
    "alerting rule",
    "alertpolic",
    "alert-polic",
    "alert_polic",
    "alert polic",
    "datadog_monitor",
    "metric_alarm",
    "metric-alert",
    "metric_alert",
    "nrql_alert",
    "grafana_rule_group",
    "alertrulegroups",
    "vmrule",
    "kind: alertingrule",
    "sentry_issue_alert",
    "sentry_metric_alert",
    "pagerduty",
    "opsgenie",
    "burnrate",
    "burn-rate",
    "burn_rate",
    "burn rate",
];

/// Read the golden-signal facts of the repository at `root`, in a walk that
/// skips vendored and build directories.
pub fn golden_signals(root: &Path) -> GoldenSignalsFacts {
    let mut deploy = BTreeSet::new();
    let mut metrics = BTreeSet::new();
    let mut alerting = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if ft.is_dir() {
                if !SKIP_DIRS.contains(&name.as_str()) {
                    stack.push(entry.path());
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let path = entry.path();
            let rp = rel(root, &path);
            let ext = Path::new(&name)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ALERTING_EXTS.contains(&ext.as_str()) {
                let text = read_capped(&path);
                if mentions_alerting(&text) {
                    alerting.insert(rp.clone());
                }
                let workload = matches!(ext.as_str(), "yaml" | "yml")
                    && (name == "Chart.yaml" || k8s_workload(&text));
                if workload && production(&rp) {
                    deploy.insert(rp);
                }
            } else if is_source(&ext)
                && !is_test_source(&name)
                && in_service_code(&rp)
                && uses_metrics(&read_capped(&path))
            {
                metrics.insert(rp);
            }
        }
    }
    let cap = |s: BTreeSet<String>| s.into_iter().take(MAX_PATHS).collect();
    GoldenSignalsFacts {
        deploy_k8s: cap(deploy),
        metrics_sources: cap(metrics),
        alerting_files: cap(alerting),
        sample_repository: non_production::root_token(root).map(str::to_string),
    }
}

/// Whether a manifest at repo-relative `rp` is in a production path: no
/// shared non-production token and no benchmark directory.
fn production(rp: &str) -> bool {
    if non_production::path_token(rp).is_some() {
        return false;
    }
    let mut dirs: Vec<&str> = rp.split('/').collect();
    dirs.pop();
    !dirs
        .iter()
        .any(|d| BENCH_DIRS.contains(&d.to_ascii_lowercase().as_str()))
}

/// Whether source `text` uses a metrics library.
fn uses_metrics(text: &str) -> bool {
    METRICS_MARKERS.iter().any(|m| text.contains(m))
        || text.match_indices("prometheus::").any(|(i, m)| {
            let rest = &text[i + m.len()..];
            RUST_PROMETHEUS_ITEMS
                .iter()
                .any(|item| rest.starts_with(item))
        })
}

/// Whether config `text` declares or mentions alerting: a marker anywhere,
/// or a line that is an `alert:` key, list item or not.
fn mentions_alerting(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ALERTING_MARKERS.iter().any(|m| lower.contains(m))
        || lower.lines().any(|l| {
            let l = l.trim_start();
            let l = l.strip_prefix('-').map_or(l, str::trim_start);
            l.starts_with("alert:")
        })
}

const CONTROL: &str = "RC-052";
const CONTROL_NAME: &str = "golden signals monitoring";

/// RC-052 from the facts: violates only in a completely walked repository
/// read as a service, with a chart or workload in a production path and a
/// metrics library in service source, where no config file mentions
/// alerting. Abstains otherwise, and never satisfies.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    crate::only_in_a_service(from_the_tree(facts), &facts.repo_kind)
}

/// RC-052 from the tree's golden-signal facts alone, before the
/// repository's kind is read.
fn from_the_tree(facts: &RepoStructure) -> StructureFinding {
    let g = &facts.golden_signals;
    let mk = |verdict, reason: String, evidence: Vec<String>| StructureFinding {
        control: CONTROL,
        control_name: CONTROL_NAME,
        verdict,
        reason,
        evidence,
        detail: String::new(),
        fix: "commit alert rules on the service's latency, traffic, errors and saturation \
              (a PrometheusRule, a Prometheus rule file, or your monitoring vendor's alert \
              resources)"
            .into(),
        severity: "medium",
        weak: false,
    };
    if let Some(token) = &g.sample_repository {
        return mk(
            Verdict::Abstain,
            format!("the repository's name marks it as sample material ({token})"),
            vec![],
        );
    }
    if g.deploy_k8s.is_empty() {
        return mk(
            Verdict::Abstain,
            "no Helm chart or Kubernetes workload (Deployment, StatefulSet, DaemonSet) in a \
             production path"
                .into(),
            vec![],
        );
    }
    if g.metrics_sources.is_empty() {
        return mk(
            Verdict::Abstain,
            "no metrics library used in service source; a dependency manifest alone does not \
             count"
                .into(),
            vec![],
        );
    }
    if !g.alerting_files.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "alerting config present ({}); which signals its alerts cover is not read",
                g.alerting_files.join(", ")
            ),
            g.alerting_files.clone(),
        );
    }
    if !facts.walk_complete {
        return mk(
            Verdict::Abstain,
            "walk truncated: absence of alerting config is not evidence".into(),
            vec![],
        );
    }
    mk(
        Verdict::Violates,
        format!(
            "the service emits metrics ({} source(s)) and is deployed to Kubernetes ({} \
             file(s)), and no config file declares or mentions an alert",
            g.metrics_sources.len(),
            g.deploy_k8s.len()
        ),
        [g.metrics_sources.clone(), g.deploy_k8s.clone()].concat(),
    )
    .with_detail(format!(
        "metrics: {}; deployed by: {}",
        g.metrics_sources.join(", "),
        g.deploy_k8s.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RepoKind;

    /// The inventory of a tree of `(path, text)` files under a root named
    /// `root`.
    fn facts_in(root: &str, files: &[(&str, &str)]) -> RepoStructure {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join(root);
        for (rp, text) in files {
            let path = base.join(rp);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        crate::inventory(&base)
    }

    fn facts(files: &[(&str, &str)]) -> RepoStructure {
        facts_in("api", files)
    }

    const GO_MOD: (&str, &str) = ("go.mod", "module example.com/api\n\ngo 1.22\n");
    const SERVER: (&str, &str) = (
        "cmd/api/main.go",
        "package main\n\nimport \"github.com/prometheus/client_golang/prometheus/promhttp\"\n\n\
         func main() {\n\thttp.Handle(\"/metrics\", promhttp.Handler())\n\thttp.ListenAndServe(\":8080\", nil)\n}\n",
    );
    const PLAIN_SERVER: (&str, &str) = (
        "cmd/api/main.go",
        "package main\n\nfunc main() { http.ListenAndServe(\":8080\", nil) }\n",
    );
    const WORKLOAD: (&str, &str) = (
        "deploy/api.yaml",
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\n",
    );
    const CHART: (&str, &str) = ("charts/api/Chart.yaml", "apiVersion: v2\nname: api\n");

    fn verdict(files: &[(&str, &str)]) -> StructureFinding {
        evaluate(&facts(files))
    }

    /// The flagged class: a service in a cluster that emits metrics and
    /// declares no alert. Each deploy shape is flagged.
    #[test]
    fn a_service_with_metrics_and_no_alerting_violates() {
        for deploy in [WORKLOAD, CHART] {
            let f = verdict(&[GO_MOD, SERVER, deploy]);
            assert_eq!(f.verdict, Verdict::Violates, "{deploy:?}: {f:?}");
            assert_eq!(f.evidence, [SERVER.0, deploy.0], "{f:?}");
        }
    }

    /// The twin: the same service with an alert rule abstains.
    #[test]
    fn any_alerting_file_abstains() {
        for alerting in [
            (
                "deploy/rules.yaml",
                "groups:\n  - name: api\n    rules:\n      - alert: HighErrorRate\n",
            ),
            (
                "deploy/monitoring.yaml",
                "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\n",
            ),
            (
                "infra/alerts.tf",
                "resource \"datadog_monitor\" \"api_latency\" {}\n",
            ),
            ("ops/api.rules", "ALERT: x\n"),
            ("ops/slo.jsonnet", "{ burnRate: 14.4 }\n"),
            ("config/notify.toml", "[pagerduty]\nkey = \"k\"\n"),
            ("charts/api/values.yaml", "alertmanager:\n  enabled: true\n"),
        ] {
            let f = verdict(&[GO_MOD, SERVER, WORKLOAD, alerting]);
            assert_eq!(f.verdict, Verdict::Abstain, "{alerting:?}: {f:?}");
            assert!(f.reason.starts_with("alerting config present"), "{f:?}");
            assert_eq!(f.evidence, [alerting.0], "{f:?}");
        }
    }

    /// A Dockerfile ships a container but says nothing of a cluster where
    /// alerting is config; the twin with a workload is flagged above.
    #[test]
    fn a_dockerfile_alone_is_no_kubernetes_deploy() {
        let f = verdict(&[
            GO_MOD,
            SERVER,
            ("Dockerfile", "FROM scratch\nEXPOSE 8080\n"),
        ]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("no Helm chart"), "{f:?}");
    }

    /// A workload under a non-production or benchmark path deploys a test
    /// rig, not the service.
    #[test]
    fn a_workload_outside_a_production_path_does_not_count() {
        for rp in [
            "test/e2e/api.yaml",
            "dev/api.yaml",
            "bench/api.yaml",
            "examples/api.yaml",
        ] {
            let f = verdict(&[
                GO_MOD,
                SERVER,
                (rp, WORKLOAD.1),
                ("Dockerfile", "EXPOSE 80\n"),
            ]);
            assert_eq!(f.verdict, Verdict::Abstain, "{rp}: {f:?}");
            assert!(f.reason.starts_with("no Helm chart"), "{rp}: {f:?}");
        }
    }

    /// Metrics named only in a dependency manifest, or used only in tests
    /// or tools, are no evidence the service exports them.
    #[test]
    fn metrics_only_in_a_manifest_or_test_abstains() {
        let f = verdict(&[
            (
                "go.mod",
                "module example.com/api\n\nrequire github.com/prometheus/client_golang v1.19.0\n",
            ),
            PLAIN_SERVER,
            WORKLOAD,
            ("cmd/api/main_test.go", SERVER.1),
            ("tools/load/main.go", SERVER.1),
        ]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("no metrics library"), "{f:?}");
    }

    /// A tool or a server with no deployment is not a deployed service, even
    /// with metrics and no alerting.
    #[test]
    fn only_a_deployed_service_violates() {
        let readme = ("README.md", "A vulnerability scanner for clusters.\n");
        let f = verdict(&[GO_MOD, SERVER, WORKLOAD, readme]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(
            f.reason.starts_with("the repository reads as a tool"),
            "{f:?}"
        );

        // A workload and metrics but no server entry point.
        let lib = (
            "pkg/metrics.go",
            "package metrics\n\nimport \"github.com/prometheus/client_golang/prometheus/promauto\"\n\nvar c = promauto.NewCounter(o)\n",
        );
        let facts = facts(&[GO_MOD, lib, WORKLOAD]);
        assert_ne!(facts.repo_kind.kind, RepoKind::Service);
        assert_eq!(evaluate(&facts).verdict, Verdict::Abstain);
    }

    /// A repository whose own name marks it sample material abstains; the
    /// same tree under a service's name is flagged above.
    #[test]
    fn a_sample_repository_abstains() {
        let f = evaluate(&facts_in("k8s-examples", &[GO_MOD, SERVER, WORKLOAD]));
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.contains("sample material"), "{f:?}");
    }

    #[test]
    fn a_truncated_walk_abstains() {
        let mut facts = facts(&[GO_MOD, SERVER, WORKLOAD]);
        facts.walk_complete = false;
        let f = evaluate(&facts);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("walk truncated"), "{f:?}");
    }

    #[test]
    fn metrics_markers_cover_each_ecosystem() {
        for text in [
            "from prometheus_client import Counter",
            "const client = require('prom-client');",
            "import io.micrometer.core.instrument.MeterRegistry;",
            "using Prometheus;",
            "use prometheus::Encoder;",
            "let r = prometheus::Registry::new();",
            "use metrics_exporter_prometheus::PrometheusBuilder;",
            "\"go.opentelemetry.io/otel/metric\"",
            "import { MeterProvider } from '@opentelemetry/sdk-metrics';",
            "from prometheus_fastapi_instrumentator import Instrumentator",
        ] {
            assert!(uses_metrics(text), "{text}");
        }
        for text in [
            "use prometheus::core::Collector;",
            "// see the prometheus docs",
            "import \"go.opentelemetry.io/otel/trace\"",
        ] {
            assert!(!uses_metrics(text), "{text}");
        }
    }

    #[test]
    fn alerting_markers_ignore_case_and_take_any_separator() {
        for text in [
            "  - alert: Down\n",
            "alert: Down\n",
            "kind: AlertingRule\n",
            "resource \"aws_cloudwatch_metric_alarm\" \"x\" {}",
            "resource \"azurerm_monitor_metric_alert\" \"x\" {}",
            "resource \"newrelic_nrql_alert_condition\" \"x\" {}",
            "resource \"grafana_rule_group\" \"x\" {}",
            "alertRuleGroups: []",
            "kind: VMRule",
            "resource \"sentry_issue_alert\" \"x\" {}",
            "opsgenie_api_key: x",
            "alert-policies: []",
            "Alerting Rules",
        ] {
            assert!(mentions_alerting(text), "{text}");
        }
        for text in [
            "alerts_enabled: false\n",
            "replicas: 3\n",
            "# alerting is out of scope\n",
        ] {
            assert!(!mentions_alerting(text), "{text}");
        }
    }
}
