//! RC-002 synthetic monitoring facts and verdict: whether a repository that
//! serves a public host from its own production config defines a synthetic
//! or uptime check that requests an HTTP(S) endpoint.
//!
//! RETRIEVAL ([`synthetic_monitoring`]) records repo-relative paths, in its
//! own walk of the tree:
//!
//! - `ingress_hosts`: YAML manifests in a production path, with no template
//!   action, whose Kubernetes `Ingress`, Gateway API `HTTPRoute`, Istio
//!   `VirtualService` or Traefik `IngressRoute` names a public host
//!   ([`public_host`]).
//! - `terraform_hosts`: Terraform files in a production path, outside any
//!   `modules/` directory, with a DNS record or custom-domain resource
//!   ([`DNS_RESOURCES`]) whose `name`, `domain_name` or `zone` is a quoted
//!   public host. A host in a variable or a local is not read: a module or a
//!   template set takes its hosts from whoever deploys it.
//! - Check definitions, read from config and code of their own kind in a
//!   path no non-production token marks: a Prometheus scrape job on the
//!   blackbox exporter (`metrics_path: /probe`) or the blackbox exporter
//!   chart's `serviceMonitor.targets`, a Prometheus Operator `Probe`, a
//!   Terraform check resource ([`CHECK_RESOURCES`]), a Kubernetes uptime
//!   check resource, a Gatus endpoint, a Checkly constructs file, and a
//!   GitHub Actions workflow that runs `curl` or `wget` on a `schedule`.
//!   Documentation, JSON data, fixtures and API description files (OpenAPI,
//!   JSON Schema) are never read as a check. The target of each check is
//!   read: a file with a check on an HTTP(S) target is listed by its kind
//!   (`blackbox_jobs`, `probe_resources`, `check_resources`,
//!   `scheduled_probes`); else a file with a check whose target is a
//!   template value, a variable or a script elsewhere is in
//!   `unread_checks`; else a file whose checks probe only TCP, ICMP or DNS
//!   targets is in `other_checks`.
//! - `sample_repository`: the token of the scanned root's own name that
//!   marks the repository as sample material
//!   ([`non_production::root_token`]).
//!
//! JUDGEMENT ([`evaluate`]), guarded by an endpoint (`ingress_hosts` or
//! `terraform_hosts` not empty): satisfies when a check requests an HTTP(S)
//! target, abstains when a check's target is not readable, and violates in
//! a completely walked repository with no check on an HTTP(S) target.
//!
//! Privacy: the facts are paths and a token, never a host or other source
//! text.

use crate::error_reporting::MAX_PATHS;
use crate::inventory::{read_capped, rel, SKIP_DIRS};
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// What the tree shows about a public endpoint and the synthetic checks on
/// it (RC-002): repo-relative paths, sorted, at most [`MAX_PATHS`] per list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyntheticMonitoringFacts {
    /// Ingress-like manifests in a production path that name a public host.
    #[serde(default)]
    pub ingress_hosts: Vec<String>,
    /// Terraform files in a production path whose DNS record or domain
    /// resource names a literal public host.
    #[serde(default)]
    pub terraform_hosts: Vec<String>,
    /// Prometheus config whose blackbox exporter job, or blackbox exporter
    /// chart values, probe an HTTP(S) target.
    #[serde(default)]
    pub blackbox_jobs: Vec<String>,
    /// Prometheus Operator `Probe` resources with an HTTP(S) target.
    #[serde(default)]
    pub probe_resources: Vec<String>,
    /// Terraform, Kubernetes and check-as-code check definitions with an
    /// HTTP(S) target.
    #[serde(default)]
    pub check_resources: Vec<String>,
    /// GitHub Actions workflows that request a literal HTTP(S) URL with
    /// `curl` or `wget` on a schedule.
    #[serde(default)]
    pub scheduled_probes: Vec<String>,
    /// Files with no HTTP(S) check and a check whose target is a template
    /// value, a variable, or a script or target list outside the file.
    #[serde(default)]
    pub unread_checks: Vec<String>,
    /// Files whose checks all probe a TCP, ICMP or DNS target.
    #[serde(default)]
    pub other_checks: Vec<String>,
    /// The token of the root directory's name that marks the repository as
    /// sample material, if any.
    #[serde(default)]
    pub sample_repository: Option<String>,
}

/// Host labels, lowercased, that make a host a placeholder or a private
/// name rather than a public one: the reserved and documentation names,
/// private and home-network suffixes, in-cluster service suffixes, the
/// wildcard-DNS services that map a name to an IP, and the names local
/// clusters and ingress controllers ship by default.
const PLACEHOLDER_LABELS: &[&str] = &[
    "example",
    "test",
    "local",
    "localhost",
    "internal",
    "invalid",
    "lan",
    "home",
    "lab",
    "svc",
    "cluster",
    "localdomain",
    "domain",
    "mydomain",
    "yourdomain",
    "company",
    "acme",
    "foo",
    "bar",
    "corp",
    "intra",
    "nip",
    "sslip",
    "xip",
    "traefik",
    "docker",
    "k3d",
    "kind",
];

/// The start of a host label that addresses the reader (`your-org.dev`):
/// the deployer fills it in.
const PLACEHOLDER_LABEL_PREFIX: &str = "your-";

/// Text, lowercased, anywhere in a host that marks it a placeholder: the
/// default Helm chart host and words that ask to be replaced.
const PLACEHOLDER_TEXT: &[&str] = &[
    "chart-example",
    "changeme",
    "placeholder",
    "sample",
    "dummy",
    "myapp",
];

/// Terraform resource types that publish a DNS name or bind a custom domain
/// to a service, in Route 53, Cloudflare, Cloud DNS, Azure DNS,
/// DigitalOcean, API Gateway and Cloud Run.
const DNS_RESOURCES: &[&str] = &[
    "aws_route53_record",
    "cloudflare_record",
    "cloudflare_dns_record",
    "google_dns_record_set",
    "azurerm_dns_a_record",
    "azurerm_dns_cname_record",
    "digitalocean_record",
    "aws_api_gateway_domain_name",
    "aws_apigatewayv2_domain_name",
    "google_cloud_run_domain_mapping",
];

/// The attributes of a [`DNS_RESOURCES`] block that hold its host.
const HOST_ATTRIBUTES: &[&str] = &["name", "domain_name", "zone"];

/// A directory, lowercased, of reusable Terraform modules: their hosts come
/// from the caller.
const MODULES_DIR: &str = "modules";

/// Extensions, lowercased, of the files a check is read from: YAML,
/// Terraform, and the TypeScript and JavaScript of check-as-code.
const CHECK_EXTS: &[&str] = &["yaml", "yml", "tf", "ts", "js", "mjs", "cjs"];

/// Terraform resource types that define a synthetic or uptime check: Google
/// Cloud uptime checks, Datadog synthetics, CloudWatch Synthetics canaries,
/// Route 53 health checks, Checkly, New Relic synthetics, Azure Application
/// Insights web tests, UptimeRobot, Better Stack, Pingdom, StatusCake and
/// Grafana synthetic monitoring.
const CHECK_RESOURCES: &[&str] = &[
    "google_monitoring_uptime_check_config",
    "datadog_synthetics_test",
    "aws_synthetics_canary",
    "aws_route53_health_check",
    "checkly_check",
    "newrelic_synthetics_monitor",
    "newrelic_synthetics_script_monitor",
    "newrelic_synthetics_step_monitor",
    "newrelic_synthetics_broken_links_monitor",
    "azurerm_application_insights_standard_web_test",
    "azurerm_application_insights_web_test",
    "uptimerobot_monitor",
    "betteruptime_monitor",
    "pingdom_check",
    "statuscake_uptime_check",
    "grafana_synthetic_monitoring_check",
];

/// The attributes of a check resource that hold what it requests, besides
/// any attribute whose name ends in `url` or `uri`.
const TARGET_ATTRIBUTES: &[&str] = &[
    "host",
    "hostname",
    "fqdn",
    "address",
    "target",
    "endpoint",
    "resource_path",
    "path",
];

/// The attributes of a check resource that name its protocol.
const PROTOCOL_ATTRIBUTES: &[&str] = &["type", "subtype", "monitor_type", "check_type", "protocol"];

/// Protocol values and nested block names, lowercased, of a check that
/// requests HTTP(S).
const HTTP_PROTOCOLS: &[&str] = &[
    "http",
    "https",
    "http_str_match",
    "https_str_match",
    "http_check",
    "api",
    "browser",
    "simple",
    "keyword",
];

/// Protocol values and nested block names, lowercased, of a check that does
/// not request HTTP(S).
const OTHER_PROTOCOLS: &[&str] = &[
    "tcp",
    "tcp_check",
    "icmp",
    "ping",
    "dns",
    "ssl",
    "port",
    "udp",
    "grpc",
    "websocket",
    "traceroute",
    "heartbeat",
    "calculated",
    "cloudwatch_metric",
];

/// Words of a blackbox exporter module name that make it a prober other
/// than HTTP.
const OTHER_MODULES: &[&str] = &["tcp", "icmp", "dns", "grpc", "ssh", "ping"];

/// The keys whose value is a list of Prometheus scrape jobs, in Prometheus
/// config and in the values of the Prometheus charts.
const SCRAPE_KEYS: &[&str] = &[
    "scrape_configs",
    "additionalScrapeConfigs",
    "extraScrapeConfigs",
];

/// The constructs of the Checkly CLI that define a check, and the ones of
/// them that request a TCP port.
const CHECKLY_CONSTRUCTS: &[&str] = &[
    "new ApiCheck(",
    "new UrlMonitor(",
    "new BrowserCheck(",
    "new MultiStepCheck(",
    "new TcpMonitor(",
    "new TcpCheck(",
];
const CHECKLY_TCP: &[&str] = &["new TcpMonitor(", "new TcpCheck("];

/// The commands a scheduled workflow step requests a URL with.
const PROBE_COMMANDS: &[&str] = &["curl", "wget"];

/// What a check requests, ordered so the best of a file's checks is the
/// largest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    /// A TCP port, an ICMP echo or a DNS query.
    Other,
    /// A template value, a variable, or a script or target list outside
    /// the definition.
    Unread,
    /// An HTTP(S) URL, host or path.
    Http,
}

/// The kinds of check definition, each with its own list of files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Blackbox,
    Probe,
    Resource,
    Schedule,
}

/// The check files of a walk, sorted by kind and by what they request.
#[derive(Default)]
struct Checks {
    blackbox: BTreeSet<String>,
    probe: BTreeSet<String>,
    resource: BTreeSet<String>,
    schedule: BTreeSet<String>,
    unread: BTreeSet<String>,
    other: BTreeSet<String>,
}

impl Checks {
    /// File `rp` under each kind of its checks that requests HTTP(S); else
    /// under `unread` or `other`, by its best check.
    fn add(&mut self, rp: &str, found: &[(Kind, Target)]) {
        let mut http = false;
        for (kind, _) in found.iter().filter(|(_, t)| *t == Target::Http) {
            http = true;
            let set = match kind {
                Kind::Blackbox => &mut self.blackbox,
                Kind::Probe => &mut self.probe,
                Kind::Resource => &mut self.resource,
                Kind::Schedule => &mut self.schedule,
            };
            set.insert(rp.to_string());
        }
        if http {
            return;
        }
        match found.iter().map(|(_, t)| *t).max() {
            Some(Target::Unread) => self.unread.insert(rp.to_string()),
            Some(Target::Other) => self.other.insert(rp.to_string()),
            _ => false,
        };
    }
}

/// Read the synthetic-monitoring facts of the repository at `root`, in a
/// walk that skips vendored and build directories.
pub fn synthetic_monitoring(root: &Path) -> SyntheticMonitoringFacts {
    let mut ingress = BTreeSet::new();
    let mut terraform = BTreeSet::new();
    let mut checks = Checks::default();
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
            let (stem, ext) = name.rsplit_once('.').unwrap_or((&name, ""));
            let ext = ext.to_ascii_lowercase();
            if !CHECK_EXTS.contains(&ext.as_str()) || lock_file(stem) {
                continue;
            }
            let text = read_capped(&path);
            let production = non_production::path_token(&rp).is_none();
            match ext.as_str() {
                "yaml" | "yml" if workflow_file(&rp) => {
                    if let Some(t) = scheduled_probe(&text) {
                        checks.add(&rp, &[(Kind::Schedule, t)]);
                    }
                }
                "yaml" | "yml" => {
                    if production && !text.contains("{{") && ingress_host(&text) {
                        ingress.insert(rp.clone());
                    }
                    if check_path(&rp) {
                        checks.add(&rp, &yaml_checks(&rp, &text));
                    }
                }
                "tf" => {
                    if production && !in_modules(&rp) && terraform_host(&text) {
                        terraform.insert(rp.clone());
                    }
                    if check_path(&rp) {
                        let found: Vec<_> = terraform_checks(&text)
                            .into_iter()
                            .map(|t| (Kind::Resource, t))
                            .collect();
                        checks.add(&rp, &found);
                    }
                }
                _ if check_path(&rp) => {
                    if let Some(t) = checkly_check(&text) {
                        checks.add(&rp, &[(Kind::Resource, t)]);
                    }
                }
                _ => {}
            }
        }
    }
    let cap = |s: BTreeSet<String>| s.into_iter().take(MAX_PATHS).collect();
    SyntheticMonitoringFacts {
        ingress_hosts: cap(ingress),
        terraform_hosts: cap(terraform),
        blackbox_jobs: cap(checks.blackbox),
        probe_resources: cap(checks.probe),
        check_resources: cap(checks.resource),
        scheduled_probes: cap(checks.schedule),
        unread_checks: cap(checks.unread),
        other_checks: cap(checks.other),
        sample_repository: non_production::root_token(root).map(str::to_string),
    }
}

/// Whether a check at `rp` is read: no non-production token marks its path
/// (documentation, tests, fixtures, examples), save `canary`, which names
/// a synthetic canary as often as a release stage.
fn check_path(rp: &str) -> bool {
    !matches!(non_production::path_token(rp), Some(t) if t != "canary")
}

/// Whether a file stem names a dependency lock file (`package-lock`,
/// `pnpm-lock`, `.terraform.lock`): generated, and full of package names.
fn lock_file(stem: &str) -> bool {
    let stem = stem.to_ascii_lowercase();
    stem.ends_with("-lock") || stem.ends_with(".lock")
}

fn workflow_file(rp: &str) -> bool {
    rp.starts_with(".github/workflows/")
}

/// Whether `rp` lies under a Terraform `modules/` directory.
fn in_modules(rp: &str) -> bool {
    let mut dirs: Vec<&str> = rp.split('/').collect();
    dirs.pop();
    dirs.iter().any(|d| d.eq_ignore_ascii_case(MODULES_DIR))
}

/// Whether `host` is a literal public name: no wildcard or template, a dot,
/// an alphabetic top-level label, and no placeholder or private label.
pub(crate) fn public_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || non_production::placeholder_name(host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let Some(tld) = labels.last() else {
        return false;
    };
    if labels.len() < 2
        || labels.iter().any(|l| l.is_empty())
        || !tld.chars().all(|c| c.is_ascii_alphabetic())
    {
        return false;
    }
    !labels
        .iter()
        .any(|l| PLACEHOLDER_LABELS.contains(l) || l.starts_with(PLACEHOLDER_LABEL_PREFIX))
        && !PLACEHOLDER_TEXT.iter().any(|t| host.contains(t))
}

/// Whether a YAML stream holds an ingress-like object with a public host.
fn ingress_host(text: &str) -> bool {
    // A parse error ends the stream: the deserializer does not resume past it.
    serde_yaml::Deserializer::from_str(text)
        .map_while(|doc| Value::deserialize(doc).ok())
        .any(|doc| object_hosts(&doc).iter().any(|h| public_host(h)))
}

/// The hosts an `Ingress`, `HTTPRoute`, `VirtualService` or Traefik
/// `IngressRoute` object routes.
fn object_hosts(doc: &Value) -> Vec<String> {
    let spec = doc.get("spec");
    let strings = |v: Option<&Value>| -> Vec<String> {
        v.and_then(Value::as_sequence)
            .map(|s| {
                s.iter()
                    .filter_map(|h| h.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let each = |key: &str, field: &str| -> Vec<String> {
        spec.and_then(|s| s.get(key))
            .and_then(Value::as_sequence)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|i| i.get(field).and_then(Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    match doc.get("kind").and_then(Value::as_str) {
        Some("Ingress") => each("rules", "host"),
        Some("HTTPRoute") => strings(spec.and_then(|s| s.get("hostnames"))),
        Some("VirtualService") => strings(spec.and_then(|s| s.get("hosts"))),
        Some("IngressRoute") => each("routes", "match")
            .iter()
            .flat_map(|m| traefik_hosts(m))
            .collect(),
        _ => Vec::new(),
    }
}

/// The hosts of each `Host(...)` matcher of a Traefik route rule, quoted
/// with backticks or double quotes.
fn traefik_hosts(rule: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for (i, m) in rule.match_indices("Host(") {
        let preceded = rule[..i]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_ascii_alphanumeric());
        if preceded {
            continue;
        }
        let args = &rule[i + m.len()..];
        let args = &args[..args.find(')').unwrap_or(args.len())];
        hosts.extend(
            args.split(',')
                .map(|a| a.trim().trim_matches(|c| c == '`' || c == '"'))
                .filter(|a| !a.is_empty())
                .map(str::to_string),
        );
    }
    hosts
}

/// Whether Terraform `text` declares a [`DNS_RESOURCES`] block whose
/// top-level host attribute is a quoted public host.
fn terraform_host(text: &str) -> bool {
    let mut depth = 0usize;
    let mut in_dns = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if depth == 0 {
            in_dns = resource_type(trimmed).is_some_and(|t| DNS_RESOURCES.contains(&t));
        } else if depth == 1 && in_dns && host_attribute(trimmed).is_some_and(public_host) {
            return true;
        }
        depth = (depth as isize + brace_delta(trimmed)).max(0) as usize;
    }
    false
}

/// The type of a `resource "TYPE" "NAME" {` line.
fn resource_type(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("resource")?.trim_start();
    let rest = rest.strip_prefix('"')?;
    Some(&rest[..rest.find('"')?])
}

/// The quoted literal of a `name`, `domain_name` or `zone` attribute line,
/// when it holds no interpolation.
fn host_attribute(line: &str) -> Option<&str> {
    let (key, value) = line.split_once('=')?;
    if !HOST_ATTRIBUTES.contains(&key.trim()) {
        return None;
    }
    let value = value.trim().strip_prefix('"')?;
    let value = &value[..value.find('"')?];
    (!value.contains("${")).then_some(value)
}

/// The net count of braces a line opens, outside double-quoted strings.
fn brace_delta(line: &str) -> isize {
    let mut quoted = false;
    let mut delta = 0;
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            '{' if !quoted => delta += 1,
            '}' if !quoted => delta -= 1,
            '#' if !quoted => break,
            _ => {}
        }
    }
    delta
}

/// What the checks of a YAML stream request: Prometheus blackbox jobs and
/// `Probe` resources, the blackbox exporter chart's targets, Kubernetes
/// uptime check resources and Gatus endpoints. A file with a template
/// action that defines a check has an unread target.
fn yaml_checks(rp: &str, text: &str) -> Vec<(Kind, Target)> {
    if text.contains("{{") {
        let check = text.lines().any(|l| {
            let l = l.trim().replace(['"', '\''], "");
            l == "kind: Probe" || l == "metrics_path: /probe"
        });
        return if check {
            vec![(Kind::Probe, Target::Unread)]
        } else {
            Vec::new()
        };
    }
    let blackbox_file = rp.to_ascii_lowercase().contains("blackbox");
    let mut out = Vec::new();
    // A parse error ends the stream: the deserializer does not resume past it.
    for doc in serde_yaml::Deserializer::from_str(text).map_while(|d| Value::deserialize(d).ok()) {
        if api_description(&doc) {
            continue;
        }
        if let Some(t) = probe_resource(&doc) {
            out.push((Kind::Probe, t));
        }
        if let Some(t) = uptime_resource(&doc) {
            out.push((Kind::Resource, t));
        }
        let mut jobs = Vec::new();
        scrape_jobs(&doc, &mut jobs);
        blackbox_values(&doc, blackbox_file, &mut jobs);
        out.extend(jobs.into_iter().map(|t| (Kind::Blackbox, t)));
        out.extend(
            gatus_endpoints(&doc)
                .into_iter()
                .map(|t| (Kind::Resource, t)),
        );
    }
    out
}

/// Whether a YAML document is an API description (OpenAPI, Swagger,
/// AsyncAPI) or a JSON Schema: it describes objects, it runs no check.
fn api_description(doc: &Value) -> bool {
    ["openapi", "swagger", "asyncapi", "$schema"]
        .iter()
        .any(|k| doc.get(k).is_some())
}

/// The string items of a YAML sequence.
fn strings(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_sequence)
        .map(|s| s.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Whether `s` holds a template action, an environment or shell variable,
/// or a Terraform interpolation.
fn templated(s: &str) -> bool {
    s.contains("{{") || s.contains('$')
}

/// What a blackbox exporter `module` makes a probe request; [`Target::Unread`]
/// when it names no protocol (its prober is in the exporter's own config).
fn module_target(module: Option<&str>) -> Target {
    let Some(m) = module.map(str::to_ascii_lowercase) else {
        return Target::Unread;
    };
    if templated(&m) {
        Target::Unread
    } else if m.contains("http") {
        Target::Http
    } else if OTHER_MODULES.iter().any(|w| m.contains(w)) {
        Target::Other
    } else {
        Target::Unread
    }
}

/// What a probe of `target` with `module` requests: a URL by its scheme,
/// a bare host or path by its module.
fn probe_target(target: &str, module: Option<&str>) -> Target {
    let t = target.trim().to_ascii_lowercase();
    if t.is_empty() || templated(&t) {
        Target::Unread
    } else if t.starts_with("http://") || t.starts_with("https://") {
        Target::Http
    } else if t.contains("://") {
        Target::Other
    } else {
        module_target(module)
    }
}

/// Whether `doc`'s `apiVersion` is in API `group`.
fn api_group(doc: &Value, group: &str) -> bool {
    doc.get("apiVersion")
        .and_then(Value::as_str)
        .is_some_and(|v| v.starts_with(group))
}

/// What a Prometheus Operator `Probe` requests: the best of its static
/// targets, and of the ingresses it selects, which it requests over HTTP
/// unless its module says otherwise.
fn probe_resource(doc: &Value) -> Option<Target> {
    if doc.get("kind").and_then(Value::as_str) != Some("Probe")
        || !api_group(doc, "monitoring.coreos.com/")
    {
        return None;
    }
    let spec = doc.get("spec");
    let module = spec.and_then(|s| s.get("module")).and_then(Value::as_str);
    let targets = spec.and_then(|s| s.get("targets"));
    let statics = targets
        .and_then(|t| t.get("staticConfig"))
        .and_then(|c| c.get("static"));
    let mut best = strings(statics)
        .into_iter()
        .map(|t| probe_target(t, module))
        .max();
    if targets.and_then(|t| t.get("ingress")).is_some() {
        let ingress = match module_target(module) {
            Target::Other => Target::Other,
            _ => Target::Http,
        };
        best = best.max(Some(ingress));
    }
    Some(best.unwrap_or(Target::Unread))
}

/// What a Kubernetes uptime check resource requests: a Config Connector
/// `MonitoringUptimeCheckConfig` by its check block and host, a Checkly
/// operator `ApiCheck` by its endpoint.
fn uptime_resource(doc: &Value) -> Option<Target> {
    let kind = doc.get("kind").and_then(Value::as_str)?;
    let spec = doc.get("spec");
    let field = |path: &[&str]| -> Option<&str> {
        path.iter()
            .try_fold(spec?, |v, k| v.get(k))
            .and_then(Value::as_str)
    };
    if kind == "MonitoringUptimeCheckConfig" && api_group(doc, "monitoring.cnrm.cloud.google.com/")
    {
        let spec = spec?;
        if spec.get("tcpCheck").is_some() {
            return Some(Target::Other);
        }
        let host = field(&["monitoredResource", "labels", "host"]);
        return Some(match host {
            Some(h) if !templated(h) && spec.get("httpCheck").is_some() => Target::Http,
            _ => Target::Unread,
        });
    }
    if kind == "ApiCheck" && api_group(doc, "k8s.checklyhq.com/") {
        return Some(probe_target(field(&["endpoint"]).unwrap_or(""), None));
    }
    None
}

/// Push what each blackbox exporter scrape job under a [`SCRAPE_KEYS`] key
/// of `v` requests, also in a string that holds YAML (a ConfigMap's
/// `prometheus.yml`, a chart's `extraScrapeConfigs: |`).
fn scrape_jobs(v: &Value, out: &mut Vec<Target>) {
    match v {
        Value::Mapping(m) => {
            for (k, val) in m {
                let key = k.as_str().unwrap_or("");
                let yaml_text = || {
                    val.as_str()
                        .and_then(|s| serde_yaml::from_str::<Value>(s).ok())
                };
                if SCRAPE_KEYS.contains(&key) {
                    let parsed = yaml_text();
                    let jobs = parsed.as_ref().unwrap_or(val);
                    for job in jobs.as_sequence().into_iter().flatten() {
                        out.extend(blackbox_job(job));
                    }
                } else if key.ends_with(".yml") || key.ends_with(".yaml") {
                    if let Some(parsed) = yaml_text() {
                        scrape_jobs(&parsed, out);
                    }
                    scrape_jobs(val, out);
                } else {
                    scrape_jobs(val, out);
                }
            }
        }
        Value::Sequence(s) => s.iter().for_each(|i| scrape_jobs(i, out)),
        _ => {}
    }
}

/// What a scrape job on the blackbox exporter (`metrics_path: /probe`)
/// requests: the best of its static targets, by its `module` param. A job
/// with no static target reads its targets from service discovery.
fn blackbox_job(job: &Value) -> Option<Target> {
    let path = job.get("metrics_path").and_then(Value::as_str)?;
    if path.trim_end_matches('/') != "/probe" {
        return None;
    }
    let module = job.get("params").and_then(|p| p.get("module"));
    let module = module.and_then(|m| m.as_str().or_else(|| m.as_sequence()?.first()?.as_str()));
    let targets: Vec<&str> = job
        .get("static_configs")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .flat_map(|c| strings(c.get("targets")))
        .collect();
    let best = targets.into_iter().map(|t| probe_target(t, module)).max();
    Some(best.unwrap_or(Target::Unread))
}

/// Push what each of the blackbox exporter chart's `serviceMonitor.targets`
/// requests, in a mapping under a key that names the blackbox exporter, or
/// anywhere in a file whose path does. A target's module defaults to the
/// chart's `serviceMonitor.defaults.module`, else `http_2xx`.
fn blackbox_values(v: &Value, blackbox: bool, out: &mut Vec<Target>) {
    let Value::Mapping(m) = v else {
        return;
    };
    let monitor = v.get("serviceMonitor");
    if let (true, Some(targets)) = (
        blackbox,
        monitor
            .and_then(|s| s.get("targets"))
            .and_then(Value::as_sequence),
    ) {
        let default = monitor
            .and_then(|s| s.get("defaults"))
            .and_then(|d| d.get("module"))
            .and_then(Value::as_str)
            .unwrap_or("http_2xx");
        for t in targets {
            let url = t.get("url").and_then(Value::as_str).unwrap_or("");
            let module = t.get("module").and_then(Value::as_str).unwrap_or(default);
            out.push(probe_target(url, Some(module)));
        }
    }
    for (k, val) in m {
        let key = k.as_str().unwrap_or("").to_ascii_lowercase();
        blackbox_values(val, blackbox || key.contains("blackbox"), out);
    }
}

/// What each Gatus endpoint (an `endpoints` item with a `url` and
/// `conditions`) requests.
fn gatus_endpoints(doc: &Value) -> Vec<Target> {
    doc.get("endpoints")
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
        .filter(|e| e.get("conditions").is_some())
        .filter_map(|e| {
            let url = e.get("url").and_then(Value::as_str)?;
            let module = e.get("dns").map(|_| "dns");
            Some(probe_target(url, module))
        })
        .collect()
}

/// What each [`CHECK_RESOURCES`] block of Terraform `text` requests.
fn terraform_checks(text: &str) -> Vec<Target> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut block: Option<Vec<&str>> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if depth == 0 {
            if resource_type(trimmed).is_some_and(|t| CHECK_RESOURCES.contains(&t)) {
                block = Some(Vec::new());
            }
        } else if let Some(b) = block.as_mut() {
            b.push(trimmed);
        }
        depth = (depth as isize + brace_delta(trimmed)).max(0) as usize;
        if depth == 0 {
            out.extend(block.take().map(|b| check_block(&b)));
        }
    }
    out
}

/// What a check resource with body `lines` requests: an HTTP(S) URL in a
/// target attribute; else nothing HTTP when its protocol or a nested block
/// says TCP, ICMP or DNS; else HTTP when its protocol says HTTP and a target
/// attribute is literal; else its target is unread.
fn check_block(lines: &[&str]) -> Target {
    let mut url = false;
    let mut literal_target = false;
    let mut http = false;
    let mut other = false;
    for line in lines {
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_ascii_lowercase();
            let value = quoted(value.trim());
            if PROTOCOL_ATTRIBUTES.contains(&key.as_str()) {
                let p = value.unwrap_or("").to_ascii_lowercase();
                http |= HTTP_PROTOCOLS.contains(&p.as_str());
                other |= OTHER_PROTOCOLS.contains(&p.as_str());
            }
            let target_key = TARGET_ATTRIBUTES.contains(&key.as_str())
                || key.ends_with("url")
                || key.ends_with("uri");
            if let (true, Some(v)) = (target_key, value) {
                literal_target = true;
                url |= probe_target(v, None) == Target::Http;
            }
        } else if let Some(name) = line.strip_suffix('{') {
            let name = name.trim().to_ascii_lowercase();
            http |= HTTP_PROTOCOLS.contains(&name.as_str());
            other |= OTHER_PROTOCOLS.contains(&name.as_str());
        }
        // An Application Insights web test holds its URL in XML.
        url |= line
            .split("Url=\"")
            .skip(1)
            .any(|rest| probe_target(rest.split('"').next().unwrap_or(""), None) == Target::Http);
    }
    if url {
        Target::Http
    } else if other {
        Target::Other
    } else if http && literal_target {
        Target::Http
    } else {
        Target::Unread
    }
}

/// The double-quoted literal at the start of a Terraform value, when it
/// holds no interpolation.
fn quoted(value: &str) -> Option<&str> {
    let value = value.strip_prefix('"')?;
    let value = &value[..value.find('"')?];
    (!value.contains("${")).then_some(value)
}

/// What the Checkly constructs of a check-as-code file request: HTTP when
/// a string literal in it is an HTTP(S) URL with no interpolation; else
/// nothing HTTP when its only constructs are TCP checks; else unread (the
/// URL is built at run time, or the browser script is another file).
fn checkly_check(text: &str) -> Option<Target> {
    if !text.contains("checkly/constructs") || !CHECKLY_CONSTRUCTS.iter().any(|c| text.contains(c))
    {
        return None;
    }
    let literal_url = ['\'', '"', '`'].iter().any(|q| {
        text.split(*q)
            .skip(1)
            .step_by(2)
            .any(|s| probe_target(s, None) == Target::Http)
    });
    let tcp_only = CHECKLY_CONSTRUCTS
        .iter()
        .filter(|c| !CHECKLY_TCP.contains(c))
        .all(|c| !text.contains(c));
    Some(if literal_url {
        Target::Http
    } else if tcp_only {
        Target::Other
    } else {
        Target::Unread
    })
}

/// What a GitHub Actions workflow on a `schedule` trigger requests with the
/// `curl` or `wget` of its steps: HTTP when a step names a literal HTTP(S)
/// URL, else unread (a secret or a variable). `None` for a workflow with no
/// schedule or no such step.
fn scheduled_probe(text: &str) -> Option<Target> {
    let doc = serde_yaml::from_str::<Value>(text).ok()?;
    // YAML 1.1 reads a bare `on` key as the boolean true.
    let on = doc
        .get("on")
        .or_else(|| doc.as_mapping().and_then(|m| m.get(Value::Bool(true))));
    if !on
        .and_then(Value::as_mapping)
        .is_some_and(|m| m.contains_key("schedule"))
    {
        return None;
    }
    let jobs = doc.get("jobs").and_then(Value::as_mapping)?;
    jobs.values()
        .filter_map(|job| job.get("steps").and_then(Value::as_sequence))
        .flatten()
        .filter_map(|step| step.get("run").and_then(Value::as_str))
        .filter(|run| {
            run.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .any(|word| PROBE_COMMANDS.contains(&word))
        })
        .map(|run| {
            let url = run
                .split_whitespace()
                .map(|w| w.trim_matches(|c| c == '"' || c == '\''))
                .any(|w| probe_target(w, None) == Target::Http);
            if url {
                Target::Http
            } else {
                Target::Unread
            }
        })
        .max()
}

const CONTROL: &str = "RC-002";
const CONTROL_NAME: &str = "synthetic monitoring";

/// RC-002 from the facts, for a repository that serves a public host from
/// production config: satisfies when a check requests an HTTP(S) target,
/// abstains when a check's target is not readable or the walk was cut
/// short, and violates otherwise. Abstains with no public host.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    let s = &facts.synthetic_monitoring;
    let mk = |verdict, reason: String, evidence: Vec<String>| StructureFinding {
        control: CONTROL,
        control_name: CONTROL_NAME,
        verdict,
        reason,
        evidence,
        detail: String::new(),
        fix: "add a synthetic check that requests the public endpoint from outside (a \
              blackbox exporter Probe, an uptime check of your monitoring provider, or a \
              hosted uptime monitor) and alerts when it fails"
            .into(),
        severity: "medium",
        weak: false,
    };
    if let Some(token) = &s.sample_repository {
        return mk(
            Verdict::Abstain,
            format!("the repository's name marks it as sample material ({token})"),
            vec![],
        );
    }
    let endpoints = [s.ingress_hosts.clone(), s.terraform_hosts.clone()].concat();
    if endpoints.is_empty() {
        return mk(
            Verdict::Abstain,
            "no public host on an ingress, route or DNS record in a production path".into(),
            vec![],
        );
    }
    let http = [
        (
            &s.blackbox_jobs,
            "a blackbox exporter job's targets (`static_configs` or `serviceMonitor.targets`) \
             include an HTTP(S) endpoint",
        ),
        (
            &s.probe_resources,
            "a Probe's `spec.targets` include an HTTP(S) endpoint",
        ),
        (
            &s.check_resources,
            "an uptime or synthetic check's URL or host setting is an HTTP(S) endpoint",
        ),
        (
            &s.scheduled_probes,
            "a scheduled workflow step's `run` requests a literal HTTP(S) URL",
        ),
    ];
    if let Some((paths, how)) = http.iter().find(|(p, _)| !p.is_empty()) {
        let evidence = http.iter().flat_map(|(p, _)| p.iter().cloned()).collect();
        return mk(Verdict::Satisfies, format!("{}: {how}", paths[0]), evidence);
    }
    if !s.unread_checks.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "a check's target is a template value, a variable, or a script or target list \
                 outside the file ({}); which endpoint it requests is not read",
                s.unread_checks.join(", ")
            ),
            s.unread_checks.clone(),
        );
    }
    if !facts.walk_complete {
        return mk(
            Verdict::Abstain,
            "walk truncated: absence of a synthetic check is not evidence".into(),
            vec![],
        );
    }
    let detail = format!("public hosts: {}", endpoints.join(", "));
    if !s.other_checks.is_empty() {
        return mk(
            Verdict::Violates,
            format!(
                "{} public host(s) served from production config, and the checks in {} probe \
                 only TCP, ICMP or DNS (their module, type or check block): none requests an \
                 HTTP(S) endpoint",
                endpoints.len(),
                s.other_checks.join(", ")
            ),
            [endpoints, s.other_checks.clone()].concat(),
        )
        .with_detail(detail);
    }
    mk(
        Verdict::Violates,
        format!(
            "{} public host(s) served from production config, and no blackbox exporter job, \
             Probe, uptime or synthetic check resource, or scheduled workflow requests one",
            endpoints.len()
        ),
        endpoints,
    )
    .with_detail(detail)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn verdict(files: &[(&str, &str)]) -> StructureFinding {
        evaluate(&facts_in("shop", files))
    }

    const INGRESS: (&str, &str) = (
        "deploy/ingress.yaml",
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  \
         rules:\n    - host: shop.acmeshop.io\n      http: {}\n",
    );
    const HTTP_ROUTE: (&str, &str) = (
        "deploy/route.yaml",
        "apiVersion: gateway.networking.k8s.io/v1\nkind: HTTPRoute\nspec:\n  hostnames:\n    \
         - api.acmeshop.io\n",
    );
    const VIRTUAL_SERVICE: (&str, &str) = (
        "deploy/vs.yml",
        "apiVersion: networking.istio.io/v1\nkind: VirtualService\nspec:\n  hosts:\n    - \
         web\n    - www.acmeshop.io\n",
    );
    const INGRESS_ROUTE: (&str, &str) = (
        "deploy/traefik.yaml",
        "apiVersion: traefik.io/v1alpha1\nkind: IngressRoute\nspec:\n  routes:\n    - match: \
         Host(`app.acmeshop.io`) && PathPrefix(`/`)\n",
    );
    const ROUTE53: (&str, &str) = (
        "infra/dns.tf",
        "resource \"aws_route53_record\" \"www\" {\n  zone_id = aws_route53_zone.main.zone_id\n  \
         name    = \"www.acmeshop.io\"\n  type    = \"A\"\n  alias {\n    name = \
         aws_lb.web.dns_name\n  }\n}\n",
    );

    /// The flagged class: each ingress-like kind and a Terraform DNS record
    /// with a literal public host, and no synthetic check.
    #[test]
    fn a_public_host_with_no_check_violates() {
        for endpoint in [INGRESS, HTTP_ROUTE, VIRTUAL_SERVICE, INGRESS_ROUTE, ROUTE53] {
            let f = verdict(&[endpoint]);
            assert_eq!(f.verdict, Verdict::Violates, "{endpoint:?}: {f:?}");
            assert_eq!(f.evidence, [endpoint.0], "{f:?}");
        }
    }

    /// The verdict of `check` beside each kind of endpoint, which must
    /// agree; the finding beside the ingress.
    fn beside_endpoints(check: (&str, &str)) -> StructureFinding {
        let f = verdict(&[INGRESS, check]);
        let g = verdict(&[ROUTE53, check]);
        assert_eq!(f.verdict, g.verdict, "{check:?}: {f:?} / {g:?}");
        f
    }

    /// Assert each check satisfies, with its file as evidence and in the
    /// reason, beside a public host.
    fn assert_satisfies(checks: &[(&str, &str)]) {
        for check in checks {
            let f = beside_endpoints(*check);
            assert_eq!(f.verdict, Verdict::Satisfies, "{check:?}: {f:?}");
            assert_eq!(f.evidence, [check.0], "{f:?}");
            assert!(f.reason.starts_with(check.0), "{f:?}");
        }
    }

    /// Assert each check violates as a check on no HTTP(S) target.
    fn assert_other(checks: &[(&str, &str)]) {
        for check in checks {
            let f = beside_endpoints(*check);
            assert_eq!(f.verdict, Verdict::Violates, "{check:?}: {f:?}");
            assert!(f.reason.contains(check.0), "{f:?}");
            assert!(f.reason.contains("only TCP, ICMP or DNS"), "{f:?}");
        }
    }

    /// Assert each check abstains, its target not read.
    fn assert_unread(checks: &[(&str, &str)]) {
        for check in checks {
            let f = beside_endpoints(*check);
            assert_eq!(f.verdict, Verdict::Abstain, "{check:?}: {f:?}");
            assert_eq!(f.evidence, [check.0], "{f:?}");
            assert!(f.reason.starts_with("a check's target"), "{f:?}");
        }
    }

    /// Assert each file is no check: the endpoint violates beside it.
    fn assert_no_check(files: &[(&str, &str)]) {
        for file in files {
            let f = beside_endpoints(*file);
            assert_eq!(f.verdict, Verdict::Violates, "{file:?}: {f:?}");
            assert!(f.reason.contains("no blackbox exporter job"), "{f:?}");
        }
    }

    const SCRAPE_JOB: &str = "scrape_configs:\n  - job_name: svc-a-http\n    metrics_path: \
                              /probe\n    params:\n      module: [http_2xx]\n    \
                              static_configs:\n      - targets:\n          - \
                              https://svc-a.example.test/healthz\n";

    /// A blackbox exporter scrape job satisfies by its targets and module,
    /// in Prometheus config, in a ConfigMap and in the exporter chart's
    /// values.
    #[test]
    fn a_blackbox_job_is_read_by_its_targets() {
        let configmap = format!(
            "apiVersion: v1\nkind: ConfigMap\ndata:\n  prometheus.yml: |\n{}",
            SCRAPE_JOB
                .lines()
                .map(|l| format!("    {l}\n"))
                .collect::<String>()
        );
        assert_satisfies(&[
            ("monitoring/prometheus.yml", SCRAPE_JOB),
            ("monitoring/configmap.yaml", &configmap),
            (
                "monitoring/values.yaml",
                "prometheus-blackbox-exporter:\n  serviceMonitor:\n    enabled: true\n    \
                 targets:\n      - name: svc-a\n        url: https://svc-a.example.test/\n",
            ),
            (
                "monitoring/prometheus.yml",
                &SCRAPE_JOB.replace("https://svc-a.example.test/healthz", "svc-a.example.test"),
            ),
        ]);
        assert_other(&[(
            "monitoring/prometheus.yml",
            &SCRAPE_JOB.replace("http_2xx", "tcp_connect").replace(
                "https://svc-a.example.test/healthz",
                "svc-a.example.test:443",
            ),
        )]);
        assert_unread(&[
            (
                "monitoring/prometheus.yml",
                &SCRAPE_JOB.replace("https://svc-a.example.test/healthz", "${TARGET_URL}"),
            ),
            (
                "monitoring/prometheus.yml",
                "scrape_configs:\n  - job_name: svc-a\n    metrics_path: /probe\n    \
                 file_sd_configs:\n      - files: [/etc/targets/*.yml]\n",
            ),
        ]);
        // Exporter modules with no target, and a job on another exporter,
        // are no check.
        assert_no_check(&[
            (
                "monitoring/blackbox.yml",
                "modules:\n  http_2xx:\n    prober: http\n",
            ),
            (
                "monitoring/prometheus.yml",
                &SCRAPE_JOB.replace("/probe", "/snmp"),
            ),
        ]);
    }

    const PROBE: &str = "apiVersion: monitoring.coreos.com/v1\nkind: Probe\nmetadata:\n  name: \
                         svc-a\nspec:\n  module: http_2xx\n  prober:\n    url: \
                         blackbox:9115\n  targets:\n    staticConfig:\n      static:\n        \
                         - https://svc-a.example.test\n";

    /// A Prometheus Operator `Probe` satisfies by its static or ingress
    /// targets, and its module.
    #[test]
    fn a_probe_resource_is_read_by_its_targets() {
        assert_satisfies(&[
            ("monitoring/probe.yaml", PROBE),
            (
                "monitoring/probe.yaml",
                "apiVersion: monitoring.coreos.com/v1\nkind: Probe\nspec:\n  module: \
                 http_2xx\n  targets:\n    ingress:\n      selector:\n        \
                 matchLabels:\n          app: svc-a\n",
            ),
        ]);
        assert_other(&[(
            "monitoring/probe.yaml",
            &PROBE
                .replace("http_2xx", "icmp")
                .replace("https://svc-a.example.test", "svc-a.example.test"),
        )]);
        assert_unread(&[
            (
                "charts/svc-a/templates/probe.yaml",
                "apiVersion: monitoring.coreos.com/v1\nkind: Probe\nspec:\n  module: \
                 http_2xx\n  targets:\n    staticConfig:\n      static:\n        - {{ \
                 .Values.url }}\n",
            ),
            (
                "monitoring/probe.yaml",
                "apiVersion: monitoring.coreos.com/v1\nkind: Probe\nspec:\n  module: \
                 http_2xx\n",
            ),
        ]);
    }

    /// A Terraform check resource satisfies by an HTTP(S) URL, or by an
    /// HTTP protocol and a literal host or path.
    #[test]
    fn a_terraform_check_is_read_by_its_target() {
        let uptime = "resource \"google_monitoring_uptime_check_config\" \"svc_a\" {\n  \
                      display_name = \"svc-a\"\n  http_check {\n    path = \"/healthz\"\n    \
                      use_ssl = true\n  }\n  monitored_resource {\n    type = \"uptime_url\"\n    \
                      labels = {\n      host = \"svc-a.example.test\"\n    }\n  }\n}\n";
        let datadog = "resource \"datadog_synthetics_test\" \"svc_a\" {\n  type = \"api\"\n  \
                       subtype = \"http\"\n  request_definition {\n    method = \"GET\"\n    url \
                       = \"https://svc-a.example.test/healthz\"\n  }\n  message = \"svc-a is \
                       down\"\n}\n";
        assert_satisfies(&[
            ("infra/uptime.tf", uptime),
            ("infra/synthetics.tf", datadog),
            (
                "infra/health.tf",
                "resource \"aws_route53_health_check\" \"svc_a\" {\n  fqdn = \
                 \"svc-a.example.test\"\n  type = \"HTTPS\"\n  resource_path = \"/\"\n}\n",
            ),
            (
                "infra/webtest.tf",
                "resource \"azurerm_application_insights_web_test\" \"svc_a\" {\n  \
                 configuration = <<XML\n<WebTest><Items><Request \
                 Url=\"https://svc-a.example.test/\" /></Items></WebTest>\nXML\n}\n",
            ),
        ]);
        assert_other(&[
            (
                "infra/uptime.tf",
                &uptime.replace(
                    "http_check {\n    path = \"/healthz\"\n    use_ssl = true",
                    "tcp_check {\n    port = 5432",
                ),
            ),
            (
                "infra/synthetics.tf",
                "resource \"datadog_synthetics_test\" \"db\" {\n  type = \"api\"\n  subtype = \
                 \"tcp\"\n  request_definition {\n    host = \"db.example.test\"\n    port = \
                 5432\n  }\n}\n",
            ),
        ]);
        assert_unread(&[
            (
                "infra/synthetics.tf",
                &datadog.replace("\"https://svc-a.example.test/healthz\"", "var.health_url"),
            ),
            (
                "infra/canary.tf",
                "resource \"aws_synthetics_canary\" \"svc_a\" {\n  name = \"svc-a\"\n  \
                 s3_bucket = \"svc-a-canaries\"\n  s3_key = \"canary.zip\"\n  handler = \
                 \"index.handler\"\n}\n",
            ),
        ]);
    }

    /// A Kubernetes uptime check resource and a Gatus endpoint satisfy by
    /// their HTTP(S) target.
    #[test]
    fn a_kubernetes_or_config_check_is_read_by_its_target() {
        let cnrm = "apiVersion: monitoring.cnrm.cloud.google.com/v1beta1\nkind: \
                    MonitoringUptimeCheckConfig\nspec:\n  httpCheck:\n    path: /healthz\n  \
                    monitoredResource:\n    type: uptime_url\n    labels:\n      host: \
                    svc-a.example.test\n";
        let gatus =
            "endpoints:\n  - name: svc-a\n    url: https://svc-a.example.test/healthz\n    \
                     conditions:\n      - \"[STATUS] == 200\"\n";
        assert_satisfies(&[
            ("monitoring/uptime.yaml", cnrm),
            ("monitoring/gatus.yaml", gatus),
            (
                "monitoring/checks.yaml",
                "apiVersion: k8s.checklyhq.com/v1alpha1\nkind: ApiCheck\nspec:\n  endpoint: \
                 https://svc-a.example.test/\n",
            ),
        ]);
        assert_other(&[
            (
                "monitoring/uptime.yaml",
                &cnrm.replace(
                    "httpCheck:\n    path: /healthz",
                    "tcpCheck:\n    port: 5432",
                ),
            ),
            (
                "monitoring/gatus.yaml",
                &gatus.replace(
                    "https://svc-a.example.test/healthz",
                    "tcp://db.example.test:5432",
                ),
            ),
        ]);
        assert_unread(&[(
            "monitoring/gatus.yaml",
            &gatus.replace("https://svc-a.example.test/healthz", "${SVC_A_URL}"),
        )]);
    }

    /// A Checkly constructs file satisfies by a literal HTTP(S) URL.
    #[test]
    fn a_checkly_construct_is_read_by_its_url() {
        let api = "import { ApiCheck } from 'checkly/constructs'\n\nnew ApiCheck('svc-a', {\n  \
                   name: 'svc-a',\n  request: { method: 'GET', url: \
                   'https://svc-a.example.test/healthz' },\n})\n";
        assert_satisfies(&[("__checks__/svc-a.check.ts", api)]);
        assert_other(&[(
            "__checks__/db.check.ts",
            "import { TcpMonitor } from 'checkly/constructs'\n\nnew TcpMonitor('db', {\n  \
             request: { hostname: 'db.example.test', port: 5432 },\n})\n",
        )]);
        assert_unread(&[(
            "__checks__/svc-a.check.ts",
            &api.replace(
                "'https://svc-a.example.test/healthz'",
                "`${process.env.SVC_A_URL}/healthz`",
            ),
        )]);
        // Application code that requests a URL is no check.
        assert_no_check(&[(
            "src/client.ts",
            "export const get = () => fetch('https://svc-a.example.test/')\n",
        )]);
    }

    /// A workflow that requests a literal URL on a schedule is a check on
    /// it; one that takes its URL from a secret is not read; the same
    /// workflow on push is no check.
    #[test]
    fn a_scheduled_curl_is_read_by_its_url() {
        let scheduled = (
            ".github/workflows/ping.yml",
            "on:\n  schedule:\n    - cron: '*/15 * * * *'\njobs:\n  ping:\n    runs-on: \
             ubuntu-latest\n    steps:\n      - run: curl -fsS https://shop.acmeshop.io/\n",
        );
        assert_satisfies(&[scheduled]);
        assert_unread(&[(
            scheduled.0,
            &scheduled
                .1
                .replace("https://shop.acmeshop.io/", "\"${{ secrets.SVC_A_URL }}\""),
        )]);

        let on_push = (
            scheduled.0,
            &*scheduled
                .1
                .replace("schedule:\n    - cron: '*/15 * * * *'", "push: {}"),
        );
        let f = verdict(&[INGRESS, on_push]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    /// Documentation, API descriptions, data JSON and test fixtures that
    /// mention or show a check are no check: the endpoint violates.
    #[test]
    fn documentation_and_schemas_are_no_check() {
        assert_no_check(&[
            (
                "docs/monitoring.md",
                "We probe https://svc-a.example.test with the blackbox exporter.\n",
            ),
            ("docs/monitoring/probe.yaml", PROBE),
            ("docs/prometheus.yml", SCRAPE_JOB),
            ("test/fixtures/probe.yaml", PROBE),
            (
                "examples/uptime.tf",
                "resource \"checkly_check\" \"a\" {\n  type = \"API\"\n  request {\n    url = \
                 \"https://svc-a.example.test/\"\n  }\n}\n",
            ),
            (
                "api/openapi.yaml",
                "openapi: 3.0.0\npaths:\n  /uptime-checks:\n    get:\n      summary: List \
                 synthetic uptime checks\ncomponents:\n  schemas:\n    Probe:\n      \
                 properties:\n        url:\n          example: https://svc-a.example.test/\n\
                 endpoints:\n  - url: https://svc-a.example.test/\n    conditions: []\n",
            ),
            (
                "schemas/probe.schema.yaml",
                "$schema: https://json-schema.example.test/draft\nkind: Probe\n\
                 scrape_configs:\n  - metrics_path: /probe\n    static_configs:\n      - \
                 targets: [https://svc-a.example.test/]\n",
            ),
            (
                "analysis/checks.json",
                "{\"kind\": \"Probe\", \"metrics_path\": \"/probe\", \"url\": \
                 \"https://svc-a.example.test/\"}\n",
            ),
        ]);
    }

    /// Placeholder, private and wildcard hosts are not public endpoints.
    #[test]
    fn a_placeholder_or_private_host_is_no_endpoint() {
        for host in [
            "chart-example.local",
            "shop.example.com",
            "*.acmeshop.io",
            "api.your-org.org",
            "grafana.home.lab",
            "web.svc",
            "app.127.0.0.1.nip.io",
            "shop",
            "shop.io.42",
            "${DOMAIN}",
            "changeme.acmeshop.io",
        ] {
            assert!(!public_host(host), "{host}");
            let f = verdict(&[(INGRESS.0, &*INGRESS.1.replace("shop.acmeshop.io", host))]);
            assert_eq!(f.verdict, Verdict::Abstain, "{host}: {f:?}");
            assert!(f.reason.starts_with("no public host"), "{host}: {f:?}");
        }
        assert!(public_host("shop.acmeshop.io."));
    }

    /// A manifest under a non-production path, or a chart template, is not
    /// a host this repository serves; the twin in `deploy/` is flagged.
    #[test]
    fn a_host_outside_a_production_path_does_not_count() {
        for rp in [
            "test/ingress.yaml",
            "examples/ingress.yaml",
            "dev/ingress.yaml",
        ] {
            let f = verdict(&[(rp, INGRESS.1)]);
            assert_eq!(f.verdict, Verdict::Abstain, "{rp}: {f:?}");
        }
        let template = format!("{}  annotations: {{{{ .Values.x }}}}\n", INGRESS.1);
        let f = verdict(&[("charts/web/templates/ingress.yaml", &template)]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
    }

    /// A Terraform host from a variable, a resource in a module, or a load
    /// balancer with no DNS name is not a literal endpoint.
    #[test]
    fn a_terraform_endpoint_needs_a_literal_host() {
        for (rp, text) in [
            (
                ROUTE53.0,
                ROUTE53.1.replace("\"www.acmeshop.io\"", "var.domain"),
            ),
            (
                ROUTE53.0,
                ROUTE53
                    .1
                    .replace("www.acmeshop.io", "${var.sub}.acmeshop.io"),
            ),
            ("modules/dns/main.tf", ROUTE53.1.to_string()),
            (
                "infra/lb.tf",
                "resource \"aws_lb\" \"web\" {\n  name = \"web.acmeshop.io\"\n}\n".into(),
            ),
        ] {
            let f = verdict(&[(rp, &text)]);
            assert_eq!(f.verdict, Verdict::Abstain, "{rp}: {text}: {f:?}");
        }
        // The alias block's nested `name` is not the record's host.
        assert!(!terraform_host(
            "resource \"aws_route53_record\" \"a\" {\n  name = var.n\n  alias {\n    name = \"x.acmeshop.io\"\n  }\n}\n"
        ));
        for (ty, attr) in [
            ("cloudflare_record", "name"),
            ("aws_apigatewayv2_domain_name", "domain_name"),
            ("google_dns_record_set", "name"),
        ] {
            let text = format!("resource \"{ty}\" \"r\" {{\n  {attr} = \"api.acmeshop.io\"\n}}\n");
            assert!(terraform_host(&text), "{text}");
        }
    }

    /// A repository whose own name marks it sample material abstains; the
    /// same tree under another name is flagged above.
    #[test]
    fn a_sample_repository_abstains() {
        let f = evaluate(&facts_in("k8s-examples", &[INGRESS]));
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.contains("sample material"), "{f:?}");
    }

    #[test]
    fn a_truncated_walk_abstains() {
        let mut facts = facts_in("shop", &[INGRESS]);
        facts.walk_complete = false;
        let f = evaluate(&facts);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("walk truncated"), "{f:?}");
    }

    /// A lock file names packages, not checks.
    #[test]
    fn a_lock_file_is_not_read_for_mentions() {
        let lock = ("package-lock.json", "{\"node_modules/gatus\": {}}\n");
        let f = verdict(&[INGRESS, lock]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    #[test]
    fn traefik_hosts_read_each_host_matcher() {
        assert_eq!(
            traefik_hosts("Host(`a.acmeshop.io`, `b.acmeshop.io`) || Host(\"c.acmeshop.io\")"),
            ["a.acmeshop.io", "b.acmeshop.io", "c.acmeshop.io"]
        );
        assert!(traefik_hosts("HostSNI(`*`)").is_empty());
        assert!(traefik_hosts("XHost(`a.acmeshop.io`)").is_empty());
    }
}
