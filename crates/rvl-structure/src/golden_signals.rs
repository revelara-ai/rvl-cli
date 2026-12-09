//! RC-052 golden-signal monitoring facts and verdict: whether a deployed
//! service that emits metrics has alerts on its latency and its errors.
//!
//! RETRIEVAL ([`golden_signals`]) records repo-relative paths, in its own
//! walk of the tree:
//!
//! - `deploy_k8s`: a Helm chart (`Chart.yaml`) or a Kubernetes workload
//!   (`Deployment`, `StatefulSet`, `DaemonSet`) in a production path. A
//!   Dockerfile or a Procfile does not count: the rule is about a service
//!   that runs in a cluster, where alerting is declared as config.
//! - `metrics_sources`: service source files ([`in_service_code`], not a
//!   test file) that import or call a metrics library. A dependency manifest
//!   that names one is not evidence that the service exports anything.
//! - `alerting_files`: alert rule files in a production path: the files the
//!   Prometheus rule retriever claims (rule groups, sloth SLOs), rule
//!   resources, Kubernetes alerting resources ([`ALERT_KINDS`]) and
//!   Terraform alerting resources ([`TF_ALERT_RESOURCES`]). Documentation,
//!   tests, examples and API descriptions are not alert rules.
//! - `latency`, `errors`, `traffic`, `saturation`: per golden signal, the
//!   alert settings that watch it, as a path and the name of the setting
//!   read ([`signals`]). A sloth SLO, and a burn-rate alert on an SLI,
//!   counts for the signal of its SLI ([`sli_signal`]).
//! - `unread_rules`: alert rule files whose rules are templated or not
//!   valid, so which signals they watch is not read.
//! - `sample_repository`: the token of the scanned root's own name that
//!   marks the repository as sample material
//!   ([`non_production::root_token`]).
//!
//! JUDGEMENT ([`evaluate`]) is guarded by `repo_kind` = `service`,
//! `deploy_k8s` present and `metrics_sources` not empty. It satisfies when
//! alerts watch latency and errors; violates when alert rules miss either,
//! or when there are none; and abstains only when the missing signal may be
//! in a rule it could not read or in a part of the tree the walk did not
//! reach.
//!
//! Privacy: the facts are paths, setting names and a token, never source
//! text.

use crate::error_reporting::MAX_PATHS;
use crate::inventory::{read_capped, rel, SKIP_DIRS};
use crate::repo_kind::{in_service_code, is_source, is_test_source, k8s_workload};
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_config::prometheus::PrometheusRules;
use rvl_config::ConfigRetriever;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// One alert setting that watches a golden signal: the file, and the
/// setting read in it (`alert expr`, `datadog_monitor query`).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SignalSource {
    pub path: String,
    pub setting: String,
}

impl SignalSource {
    fn label(&self) -> String {
        format!("{} ({})", self.path, self.setting)
    }
}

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
    /// Alert rule files in a production path.
    #[serde(default)]
    pub alerting_files: Vec<String>,
    /// Alert settings that watch latency.
    #[serde(default)]
    pub latency: Vec<SignalSource>,
    /// Alert settings that watch errors.
    #[serde(default)]
    pub errors: Vec<SignalSource>,
    /// Alert settings that watch traffic.
    #[serde(default)]
    pub traffic: Vec<SignalSource>,
    /// Alert settings that watch saturation.
    #[serde(default)]
    pub saturation: Vec<SignalSource>,
    /// Alert rule files whose rules could not be read.
    #[serde(default)]
    pub unread_rules: Vec<String>,
    /// The token of the root directory's name that marks the repository as
    /// sample material, if any.
    #[serde(default)]
    pub sample_repository: Option<String>,
}

/// A golden signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signal {
    Latency,
    Errors,
    Traffic,
    Saturation,
}

/// What an alert expression says, lowercased, matched as substrings, when
/// it watches latency: a quantile, percentile or histogram bucket, or a
/// duration or response-time metric.
const LATENCY_MARKERS: &[&str] = &[
    "quantile",
    "percentile",
    "p50",
    "p90",
    "p95",
    "p99",
    "_bucket",
    "duration",
    "latency",
    "response_time",
    "responsetime",
    "elapsed",
];

/// ... when it watches errors: an error or 5xx status selector, an error
/// ratio, a failure or exception count.
const ERROR_MARKERS: &[&str] = &[
    "error",
    "5..",
    "5xx",
    "code=~\"5",
    "status=~\"5",
    "code!=\"ok\"",
    "fail",
    "exception",
];

/// ... when it watches saturation: CPU, memory, queue depth, connection
/// pool use, disk and file descriptors.
const SATURATION_MARKERS: &[&str] = &[
    "cpu",
    "memory",
    "queue",
    "pool",
    "connections",
    "saturation",
    "utiliz",
    "disk",
    "filesystem",
    "throttl",
    "oom",
    "fds",
];

/// ... when it watches traffic: a request count or rate. Read only when no
/// other signal is: an error ratio divides by the request rate too.
const TRAFFIC_MARKERS: &[&str] = &["request", "qps", "rps", "throughput", "invocations"];

/// ... when it is a burn-rate alert on an SLO's error budget, whose signal
/// is that of its SLI ([`sli_signal`]).
const BURN_RATE_MARKERS: &[&str] = &["slo:", "sli_", ":sli", "burnrate", "burn_rate"];

/// The rule resources whose `spec.groups` hold Prometheus rule groups, as
/// (API group, kind).
const RULE_KINDS: &[(&str, &str)] = &[
    ("monitoring.coreos.com", "PrometheusRule"),
    ("operator.victoriametrics.com", "VMRule"),
    ("monitoring.googleapis.com", "Rules"),
    ("monitoring.googleapis.com", "ClusterRules"),
    ("monitoring.googleapis.com", "GlobalRules"),
];

/// Other Kubernetes alerting resources, as (API group, kind): Datadog
/// monitors, Grafana alert rule groups, CloudWatch alarms and Google Cloud
/// alert policies. Their expressions are read from [`EXPR_KEYS`].
const ALERT_KINDS: &[(&str, &str)] = &[
    ("datadoghq.com", "DatadogMonitor"),
    ("grafana.integreatly.org", "GrafanaAlertRuleGroup"),
    ("cloudwatch.services.k8s.aws", "MetricAlarm"),
    ("monitoring.cnrm.cloud.google.com", "MonitoringAlertPolicy"),
];

/// The keys of a Kubernetes alerting resource's spec that hold what the
/// alert watches.
const EXPR_KEYS: &[&str] = &["expr", "query", "metricName", "expression", "filter"];

/// Terraform resource types that declare an alert.
const TF_ALERT_RESOURCES: &[&str] = &[
    "datadog_monitor",
    "aws_cloudwatch_metric_alarm",
    "google_monitoring_alert_policy",
    "azurerm_monitor_metric_alert",
    "azurerm_monitor_scheduled_query_rules_alert",
    "azurerm_monitor_scheduled_query_rules_alert_v2",
    "newrelic_nrql_alert_condition",
    "newrelic_alert_condition",
    "grafana_rule_group",
    "sentry_metric_alert",
    "signalfx_detector",
];

/// The attributes of a Terraform alerting resource, nested blocks
/// included, that hold what the alert watches.
const TF_EXPR_KEYS: &[&str] = &[
    "query",
    "metric_name",
    "metric",
    "filter",
    "expr",
    "expression",
    "aggregate",
    "program_text",
];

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

/// Read the golden-signal facts of the repository at `root`, in a walk that
/// skips vendored and build directories.
pub fn golden_signals(root: &Path) -> GoldenSignalsFacts {
    let mut deploy = BTreeSet::new();
    let mut metrics = BTreeSet::new();
    let mut alerting = BTreeSet::new();
    let mut unread = BTreeSet::new();
    let mut watched: [BTreeSet<SignalSource>; 4] = Default::default();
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
            let yaml = matches!(ext.as_str(), "yaml" | "yml");
            if yaml || ext == "tf" {
                if !production(&rp) {
                    continue;
                }
                let text = read_capped(&path);
                let read = if yaml {
                    yaml_alerts(&rp, &text)
                } else {
                    terraform_alerts(&text)
                };
                if read.rules {
                    alerting.insert(rp.clone());
                }
                if read.unread {
                    unread.insert(rp.clone());
                }
                for (signal, setting) in read.watched {
                    watched[signal as usize].insert(SignalSource {
                        path: rp.clone(),
                        setting,
                    });
                }
                if yaml && (name == "Chart.yaml" || k8s_workload(&text)) {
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
    let [latency, errors, traffic, saturation] =
        watched.map(|s| s.into_iter().take(MAX_PATHS).collect());
    GoldenSignalsFacts {
        deploy_k8s: cap(deploy),
        metrics_sources: cap(metrics),
        alerting_files: cap(alerting),
        latency,
        errors,
        traffic,
        saturation,
        unread_rules: cap(unread),
        sample_repository: non_production::root_token(root).map(str::to_string),
    }
}

/// Whether a config file at repo-relative `rp` is in a production path: no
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

/// What one config file holds of alerting.
#[derive(Debug, Default)]
struct AlertRead {
    /// The file declares an alert rule or an alerting resource.
    rules: bool,
    /// A rule in it is templated or not valid, so not read.
    unread: bool,
    /// The signals its alerts watch, each with the setting read.
    watched: Vec<(Signal, String)>,
}

impl AlertRead {
    /// Record the signals of alert expression `expr`, read from `setting`;
    /// `sli` when it is an SLO's SLI.
    fn watch(&mut self, expr: &str, setting: String, sli: bool) {
        let found = if sli {
            vec![sli_signal(expr)]
        } else {
            signals(expr)
        };
        for s in found {
            self.watched.push((s, setting.clone()));
        }
    }
}

/// The golden signals alert expression `expr` watches. A burn-rate alert
/// watches the signal of its SLI; traffic is read only when no other
/// signal is.
fn signals(expr: &str) -> Vec<Signal> {
    let e = expr.to_ascii_lowercase();
    let has = |markers: &[&str]| markers.iter().any(|m| e.contains(m));
    if has(BURN_RATE_MARKERS) {
        return vec![sli_signal(expr)];
    }
    let mut out = Vec::new();
    if has(LATENCY_MARKERS) {
        out.push(Signal::Latency);
    }
    if has(ERROR_MARKERS) {
        out.push(Signal::Errors);
    }
    if has(SATURATION_MARKERS) {
        out.push(Signal::Saturation);
    }
    if out.is_empty() && has(TRAFFIC_MARKERS) {
        out.push(Signal::Traffic);
    }
    out
}

/// The signal of an SLI: latency when it counts slow requests, errors
/// otherwise (an SLI counts bad events, and a bad event that is not slow is
/// an error).
fn sli_signal(sli: &str) -> Signal {
    let s = sli.to_ascii_lowercase();
    if LATENCY_MARKERS.iter().any(|m| s.contains(m)) {
        Signal::Latency
    } else {
        Signal::Errors
    }
}

/// Helm or Go templating in a config file: control lines and chart data.
/// Prometheus's own `{{ $labels.x }}` is not templating of the file.
fn templated(text: &str) -> bool {
    text.contains("{{-") || text.contains(".Values") || text.contains(".Release")
}

/// Whether YAML `text` is an API description (OpenAPI, Swagger, JSON
/// Schema): it may describe alert rules, it declares none.
fn api_description(text: &str) -> bool {
    text.lines().any(|l| {
        ["openapi:", "swagger:", "$schema:", "\"$schema\":"]
            .iter()
            .any(|k| l.starts_with(k))
    })
}

/// The (API group, kind) of a manifest document.
fn group_kind(doc: &Value) -> (&str, &str) {
    let s = |k: &str| doc.get(k).and_then(Value::as_str).unwrap_or("");
    let group = s("apiVersion").split('/').next().unwrap_or("");
    (group, s("kind"))
}

/// Whether templated YAML `text` reads as alert rules: a top-level rule
/// group with an alert, or a rule or alerting resource kind.
fn templated_rules(text: &str) -> bool {
    let kind = |l: &str| {
        let k = l.trim_start().strip_prefix("kind:").map(str::trim);
        k.is_some_and(|k| RULE_KINDS.iter().chain(ALERT_KINDS).any(|(_, n)| *n == k))
    };
    (text.lines().any(|l| l.starts_with("groups:"))
        && text.lines().any(|l| {
            let l = l.trim_start();
            l.starts_with("- alert:") || l.starts_with("alert:")
        }))
        || text.contains("sloth.slok.dev")
        || text.lines().any(kind)
}

/// The alerting a YAML file declares: the Prometheus rule retriever's rule
/// groups and sloth SLOs, rule resources, and Kubernetes alerting resources.
fn yaml_alerts(rp: &str, text: &str) -> AlertRead {
    let mut read = AlertRead::default();
    if api_description(text) {
        return read;
    }
    if templated(text) {
        read.rules = templated_rules(text);
        read.unread = read.rules;
        return read;
    }
    let rule_file = PrometheusRules.matches_head(rp, text);
    for doc in serde_yaml::Deserializer::from_str(text) {
        let Ok(doc) = Value::deserialize(doc) else {
            read.unread = rule_file || templated_rules(text);
            read.rules |= read.unread;
            break;
        };
        let (group, kind) = group_kind(&doc);
        let spec = doc.get("spec");
        if rule_file && doc.get("groups").is_some() {
            rule_groups(doc.get("groups"), &mut read);
        } else if rule_file && doc.get("slos").is_some() {
            sloth(doc.get("slos"), &mut read);
        } else if group == "sloth.slok.dev" {
            sloth(spec.and_then(|s| s.get("slos")), &mut read);
        } else if RULE_KINDS.contains(&(group, kind)) {
            rule_groups(spec.and_then(|s| s.get("groups")), &mut read);
        } else if ALERT_KINDS.contains(&(group, kind)) {
            read.rules = true;
            if let Some(spec) = spec {
                alert_resource(spec, kind, &mut read);
            }
        }
    }
    read
}

/// The alert rules of Prometheus rule `groups`: each alert's `expr`.
fn rule_groups(groups: Option<&Value>, read: &mut AlertRead) {
    let rules = groups
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|g| g.get("rules").and_then(Value::as_sequence))
        .flatten()
        .filter(|r| r.get("alert").is_some());
    for rule in rules {
        read.rules = true;
        match rule.get("expr") {
            Some(Value::String(expr)) => read.watch(expr, "alert expr".into(), false),
            Some(Value::Number(_) | Value::Bool(_)) | None => {}
            Some(_) => read.unread = true,
        }
    }
}

/// The sloth SLOs of `slos` that alert (an `alerting` section, its page
/// and ticket alerts not both disabled): each counts for its SLI's signal.
fn sloth(slos: Option<&Value>, read: &mut AlertRead) {
    for slo in slos.and_then(Value::as_sequence).into_iter().flatten() {
        let Some(alerting) = slo.get("alerting") else {
            continue;
        };
        let disabled = |k: &str| {
            alerting
                .get(k)
                .and_then(|a| a.get("disable"))
                .and_then(Value::as_bool)
                .unwrap_or(false)
        };
        if disabled("page_alert") && disabled("ticket_alert")
            || disabled("pageAlert") && disabled("ticketAlert")
        {
            continue;
        }
        read.rules = true;
        if let Some(sli) = slo.get("sli") {
            let mut text = String::new();
            strings(sli, &mut text);
            read.watch(&text, "SLO sli".into(), true);
        }
    }
}

/// Every string under `v`, appended to `out`.
fn strings(v: &Value, out: &mut String) {
    match v {
        Value::String(s) => {
            out.push_str(s);
            out.push('\n');
        }
        Value::Sequence(items) => items.iter().for_each(|i| strings(i, out)),
        Value::Mapping(m) => m.iter().for_each(|(k, v)| {
            strings(k, out);
            strings(v, out);
        }),
        _ => {}
    }
}

/// The expressions of a Kubernetes alerting resource of `kind`: each
/// string under an [`EXPR_KEYS`] key of its `spec`.
fn alert_resource(v: &Value, kind: &str, read: &mut AlertRead) {
    match v {
        Value::Sequence(items) => items.iter().for_each(|i| alert_resource(i, kind, read)),
        Value::Mapping(m) => {
            for (k, v) in m {
                match (k.as_str(), v) {
                    (Some(k), Value::String(expr)) if EXPR_KEYS.contains(&k) => {
                        read.watch(expr, format!("{kind} {k}"), false)
                    }
                    _ => alert_resource(v, kind, read),
                }
            }
        }
        _ => {}
    }
}

/// The resource type a Terraform line opens a block of, if it opens one:
/// `resource "TYPE" "NAME" {`.
fn resource_type(line: &str) -> Option<&str> {
    line.strip_prefix("resource")?
        .trim_start()
        .strip_prefix('"')?
        .split('"')
        .next()
}

/// The alerting Terraform `text` declares: each [`TF_ALERT_RESOURCES`]
/// block and the [`TF_EXPR_KEYS`] attributes in it. A value that is a
/// variable or other reference, or an interpolation that leaves nothing to
/// read, is not read.
fn terraform_alerts(text: &str) -> AlertRead {
    let mut read = AlertRead::default();
    let mut current: Option<&str> = None;
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        if let Some(ty) = resource_type(line) {
            current = TF_ALERT_RESOURCES.contains(&ty).then_some(ty);
            read.rules |= current.is_some();
            continue;
        }
        if line.starts_with('}') {
            current = None;
            continue;
        }
        let Some(ty) = current else {
            continue;
        };
        let Some((key, value)) = line.trim().split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        if !TF_EXPR_KEYS.contains(&key) {
            continue;
        }
        let value = value.trim();
        let expr = if let Some(tag) = value.strip_prefix("<<") {
            let tag = tag.trim_start_matches('-').trim();
            let body: Vec<&str> = lines.by_ref().take_while(|l| l.trim() != tag).collect();
            body.join("\n")
        } else if value.starts_with('"') {
            value.to_string()
        } else {
            read.unread = true;
            continue;
        };
        let before = read.watched.len();
        read.watch(&expr, format!("{ty} {key}"), false);
        if read.watched.len() == before && expr.contains("${") {
            read.unread = true;
        }
    }
    read
}

const CONTROL: &str = "RC-052";
const CONTROL_NAME: &str = "golden signals monitoring";

/// RC-052 from the facts: in a repository read as a service, with a chart
/// or workload in a production path and a metrics library in service
/// source, satisfies when alerts watch latency and errors, and violates when
/// they miss either or there are none. Abstains when the guard does not
/// hold, or when a missing signal may be in an unread rule or an unwalked
/// part of the tree.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    crate::only_in_a_service(from_the_tree(facts), &facts.repo_kind)
}

/// `sources` as `path (setting)` labels, joined.
fn labels(sources: &[SignalSource]) -> String {
    sources
        .iter()
        .map(SignalSource::label)
        .collect::<Vec<_>>()
        .join(", ")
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
    let signals = [
        ("latency", &g.latency),
        ("errors", &g.errors),
        ("traffic", &g.traffic),
        ("saturation", &g.saturation),
    ];
    let detail = signals
        .iter()
        .filter(|(_, s)| !s.is_empty())
        .map(|(name, s)| format!("{name}: {}", labels(s)))
        .collect::<Vec<_>>()
        .join("; ");
    if !g.latency.is_empty() && !g.errors.is_empty() {
        let evidence: BTreeSet<String> = g
            .latency
            .iter()
            .chain(&g.errors)
            .map(|s| s.path.clone())
            .collect();
        return mk(
            Verdict::Satisfies,
            format!(
                "alerts watch latency ({}) and errors ({})",
                labels(&g.latency[..1]),
                labels(&g.errors[..1])
            ),
            evidence.into_iter().collect(),
        )
        .with_detail(detail);
    }
    let missing: Vec<&str> = signals[..2]
        .iter()
        .filter(|(_, s)| s.is_empty())
        .map(|(name, _)| *name)
        .collect();
    let missing = missing.join(" and ");
    if !g.unread_rules.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "no alert read watches {missing}, and the rules in {} are templated or not \
                 valid, so whether they do is not read",
                g.unread_rules.join(", ")
            ),
            g.unread_rules.clone(),
        )
        .with_detail(detail);
    }
    if !facts.walk_complete {
        return mk(
            Verdict::Abstain,
            "walk truncated: absence of alert rules is not evidence".into(),
            vec![],
        );
    }
    if g.alerting_files.is_empty() {
        return mk(
            Verdict::Violates,
            format!(
                "the service emits metrics ({} source(s)) and is deployed to Kubernetes ({} \
                 file(s)), and no alert rule file declares an alert",
                g.metrics_sources.len(),
                g.deploy_k8s.len()
            ),
            [g.metrics_sources.clone(), g.deploy_k8s.clone()].concat(),
        )
        .with_detail(format!(
            "metrics: {}; deployed by: {}",
            g.metrics_sources.join(", "),
            g.deploy_k8s.join(", ")
        ));
    }
    let covered: Vec<&str> = signals
        .iter()
        .filter(|(_, s)| !s.is_empty())
        .map(|(name, _)| *name)
        .collect();
    let covered = if covered.is_empty() {
        "no golden signal".to_string()
    } else {
        covered.join(", ")
    };
    mk(
        Verdict::Violates,
        format!(
            "no alert watches {missing}: the alert rules in {} watch {covered}",
            g.alerting_files.join(", ")
        ),
        g.alerting_files.clone(),
    )
    .with_detail(detail)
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

    /// A Prometheus rule file whose alerts watch latency and errors.
    const RULES: (&str, &str) = (
        "deploy/rules.yaml",
        "groups:\n  - name: api\n    rules:\n      - alert: ApiSlow\n        expr: histogram_quantile(0.99, sum(rate(http_request_duration_seconds_bucket[5m])) by (le)) > 0.5\n      - alert: ApiErrors\n        expr: sum(rate(http_requests_total{code=~\"5..\"}[5m])) / sum(rate(http_requests_total[5m])) > 0.05\n",
    );

    /// The service of the flagged class with `alerting` added.
    fn with_alerts(alerting: &[(&str, &str)]) -> StructureFinding {
        let mut files = vec![GO_MOD, SERVER, WORKLOAD];
        files.extend_from_slice(alerting);
        verdict(&files)
    }

    /// Rule files, rule resources, sloth SLOs and Terraform and Kubernetes
    /// alerting resources that watch latency and errors satisfy, and the
    /// reason names the file and the setting that decided it.
    #[test]
    fn alerts_on_latency_and_errors_satisfy() {
        let prometheus_rule = (
            "deploy/monitoring.yaml",
            "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nmetadata:\n  name: api\nspec:\n  groups:\n    - name: api\n      rules:\n        - alert: Slow\n          expr: histogram_quantile(0.95, rate(rpc_latency_bucket[5m])) > 1\n        - alert: Failing\n          expr: rate(rpc_errors_total[5m]) > 1\n",
        );
        let sloth = (
            "slo/api.yaml",
            "version: prometheus/v1\nservice: api\nslos:\n  - name: availability\n    objective: 99.9\n    sli:\n      events:\n        error_query: sum(rate(http_requests_total{code=~\"5..\"}[{{.window}}]))\n        total_query: sum(rate(http_requests_total[{{.window}}]))\n    alerting:\n      name: ApiAvailability\n  - name: latency\n    objective: 99\n    sli:\n      events:\n        error_query: sum(rate(http_request_duration_seconds_count[{{.window}}])) - sum(rate(http_request_duration_seconds_bucket{le=\"0.3\"}[{{.window}}]))\n        total_query: sum(rate(http_request_duration_seconds_count[{{.window}}]))\n    alerting:\n      name: ApiLatency\n",
        );
        let terraform = (
            "infra/alerts.tf",
            "resource \"datadog_monitor\" \"latency\" {\n  name  = \"api\"\n  query = \"avg(last_5m):avg:trace.http.request.duration{service:api} > 0.5\"\n}\n\nresource \"aws_cloudwatch_metric_alarm\" \"errors\" {\n  alarm_name  = \"api\"\n  metric_name = \"HTTPCode_Target_5XX_Count\"\n}\n",
        );
        let datadog = (
            "deploy/monitors.yaml",
            "apiVersion: datadoghq.com/v1alpha1\nkind: DatadogMonitor\nmetadata:\n  name: api-latency\nspec:\n  query: \"avg(last_5m):p99:trace.http.request{service:api} > 1\"\n  type: metric alert\n---\napiVersion: datadoghq.com/v1alpha1\nkind: DatadogMonitor\nmetadata:\n  name: api-errors\nspec:\n  query: \"sum(last_5m):sum:trace.http.request.errors{service:api}.as_count() > 10\"\n",
        );
        for (alerting, latency) in [
            (RULES, "deploy/rules.yaml (alert expr)"),
            (prometheus_rule, "deploy/monitoring.yaml (alert expr)"),
            (sloth, "slo/api.yaml (SLO sli)"),
            (terraform, "infra/alerts.tf (datadog_monitor query)"),
            (datadog, "deploy/monitors.yaml (DatadogMonitor query)"),
        ] {
            let f = with_alerts(&[alerting]);
            assert_eq!(f.verdict, Verdict::Satisfies, "{alerting:?}: {f:?}");
            assert!(f.reason.contains(&format!("latency ({latency})")), "{f:?}");
            assert_eq!(f.evidence, [alerting.0], "{f:?}");
        }
    }

    /// Alert rules that miss latency or errors violate, naming what is
    /// missing.
    #[test]
    fn alerts_that_miss_latency_or_errors_violate() {
        for (alerting, missing) in [
            (
                (
                    "deploy/monitoring.yaml",
                    "apiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nspec:\n  groups:\n    - name: api\n      rules:\n        - alert: Errors\n          expr: sum(rate(http_requests_total{status=~\"5..\"}[5m])) > 1\n        - alert: Down\n          expr: up == 0\n",
                ),
                "no alert watches latency:",
            ),
            (
                (
                    "slo/api.yaml",
                    "version: prometheus/v1\nservice: api\nslos:\n  - name: availability\n    objective: 99.9\n    sli:\n      raw:\n        error_ratio_query: sum(rate(grpc_server_handled_total{grpc_code!=\"OK\"}[{{.window}}])) / sum(rate(grpc_server_handled_total[{{.window}}]))\n    alerting:\n      name: ApiAvailability\n",
                ),
                "no alert watches latency:",
            ),
            (
                (
                    "infra/alerts.tf",
                    "resource \"aws_cloudwatch_metric_alarm\" \"cpu\" {\n  metric_name = \"CPUUtilization\"\n}\n",
                ),
                "no alert watches latency and errors: the alert rules in infra/alerts.tf watch saturation",
            ),
            (
                ("ops/rules.yml", "groups:\n- name: x\n  rules:\n  - alert: HighErrorRate\n"),
                "no alert watches latency and errors: the alert rules in ops/rules.yml watch no golden signal",
            ),
        ] {
            let f = with_alerts(&[alerting]);
            assert_eq!(f.verdict, Verdict::Violates, "{alerting:?}: {f:?}");
            assert!(f.reason.starts_with(missing), "{f:?}");
            assert_eq!(f.evidence, [alerting.0], "{f:?}");
        }
    }

    /// A sloth SLO whose page and ticket alerts are both disabled alerts on
    /// nothing.
    #[test]
    fn an_slo_with_its_alerts_disabled_is_no_alert() {
        let f = with_alerts(&[(
            "slo/api.yaml",
            "version: prometheus/v1\nservice: api\nslos:\n  - name: latency\n    sli:\n      raw:\n        error_ratio_query: x_duration_seconds\n    alerting:\n      name: A\n      page_alert:\n        disable: true\n      ticket_alert:\n        disable: true\n",
        )]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.contains("no alert rule file"), "{f:?}");
    }

    /// Documentation, data JSON, test fixtures, examples and API schemas
    /// that mention alert rules on latency and errors are not alert rules:
    /// the service still has none.
    #[test]
    fn docs_data_fixtures_and_api_schemas_are_not_alert_rules() {
        let f = with_alerts(&[
            ("docs/alerting.md", "Alert rules: `alert: ApiSlow` on latency.\n"),
            ("docs/monitoring/rules.yaml", RULES.1),
            ("test/fixtures/rules.yaml", RULES.1),
            ("examples/alerts/rules.yaml", RULES.1),
            (
                "data/alerts.json",
                "{\"alert\": \"ApiErrors\", \"expr\": \"rate(errors_total[5m])\"}\n",
            ),
            (
                "api/openapi.yaml",
                "openapi: 3.0.0\ngroups:\n  - rules:\n      - alert: ApiSlow\n        expr: histogram_quantile(0.99, x_bucket)\n      - alert: ApiErrors\n        expr: rate(errors_total[5m])\n",
            ),
            (
                "schema/rule.yaml",
                "$schema: http://json-schema.org/draft-07/schema#\ngroups:\n  - rules:\n      - alert: x\n        expr: latency_seconds\n",
            ),
            ("config/notify.toml", "[pagerduty]\nkey = \"k\"\n"),
            ("charts/api/values.yaml", "alertmanager:\n  enabled: true\n"),
        ]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert!(f.reason.contains("no alert rule file"), "{f:?}");
        assert_eq!(f.evidence, [SERVER.0, WORKLOAD.0], "{f:?}");
    }

    /// A templated rule file may hold the missing signal: abstain, naming
    /// it. Once the readable rules cover both, it does not matter.
    #[test]
    fn a_templated_rule_file_abstains_only_when_it_may_decide() {
        let templated = (
            "charts/api/templates/rules.yaml",
            "{{- if .Values.alerts }}\napiVersion: monitoring.coreos.com/v1\nkind: PrometheusRule\nspec:\n  groups:\n    - name: api\n      rules:\n        - alert: Slow\n          expr: {{ .Values.latencyExpr }}\n{{- end }}\n",
        );
        let f = with_alerts(&[templated]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.contains("latency and errors"), "{f:?}");
        assert_eq!(f.evidence, [templated.0], "{f:?}");

        let tf = (
            "infra/alerts.tf",
            "resource \"datadog_monitor\" \"x\" {\n  query = var.query\n}\n",
        );
        let f = with_alerts(&[tf]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");

        let f = with_alerts(&[templated, RULES]);
        assert_eq!(f.verdict, Verdict::Satisfies, "{f:?}");
    }

    #[test]
    fn expressions_name_the_signal_they_watch() {
        use Signal::*;
        for (expr, want) in [
            (
                "histogram_quantile(0.99, rate(http_request_duration_seconds_bucket[5m])) > 1",
                vec![Latency],
            ),
            (
                "sum(rate(http_requests_total{code=~\"5..\"}[5m])) / sum(rate(http_requests_total[5m]))",
                vec![Errors],
            ),
            ("sum(rate(http_requests_total[5m])) < 1", vec![Traffic]),
            (
                "container_memory_working_set_bytes / container_spec_memory_limit_bytes > 0.9",
                vec![Saturation],
            ),
            ("pgbouncer_pools_client_waiting_connections > 10", vec![Saturation]),
            ("rabbitmq_queue_messages_ready > 1000", vec![Saturation]),
            ("TargetResponseTime", vec![Latency]),
            ("up == 0", vec![]),
            // A burn-rate alert counts for its SLI's signal.
            (
                "slo:sli_error:ratio_rate5m{sloth_slo=\"availability\"} > (14.4 * 0.01)",
                vec![Errors],
            ),
            (
                "slo:sli_error:ratio_rate1h{sloth_slo=\"request-latency\"} > (14.4 * 0.01)",
                vec![Latency],
            ),
        ] {
            assert_eq!(signals(expr), want, "{expr}");
        }
    }
}
