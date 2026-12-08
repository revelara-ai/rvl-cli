//! RC-002 synthetic monitoring facts and verdict: whether a repository that
//! serves a public host from its own production config has any synthetic or
//! uptime check on it.
//!
//! RETRIEVAL ([`synthetic_monitoring`]) records presence only, as
//! repo-relative paths, in its own walk of the tree:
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
//! - `synthetic_mentions`: config files, in any directory the walk reads,
//!   that declare or mention a synthetic or uptime check.
//! - `scheduled_probes`: GitHub Actions workflows with a `schedule` trigger
//!   whose steps run `curl` or `wget`, a hand-rolled uptime check.
//! - `sample_repository`: the token of the scanned root's own name that
//!   marks the repository as sample material
//!   ([`non_production::root_token`]).
//!
//! JUDGEMENT ([`evaluate`]) is one expectation: `synthetic_mentions` is not
//! empty, guarded by an endpoint (`ingress_hosts` or `terraform_hosts` not
//! empty). It violates only when the guard holds, the walk was complete, no
//! config file mentions a synthetic check and no scheduled workflow probes
//! with `curl` or `wget`. A mention abstains rather than satisfies: which
//! hosts the check covers is not read.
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
    /// Config files that declare or mention a synthetic or uptime check.
    #[serde(default)]
    pub synthetic_mentions: Vec<String>,
    /// GitHub Actions workflows that run `curl` or `wget` on a schedule.
    #[serde(default)]
    pub scheduled_probes: Vec<String>,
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

/// Extensions, lowercased, of the config files a synthetic check is declared
/// in: YAML, Helm templates, Terraform and tfvars, HCL, JSON, jsonnet and
/// TOML.
const SYNTHETIC_EXTS: &[&str] = &[
    "yaml", "yml", "tpl", "tf", "tfvars", "hcl", "json", "jsonnet", "toml",
];

/// What a synthetic-check config says, lowercased, matched as substrings:
/// the Prometheus blackbox exporter and its probes and metrics, the
/// Prometheus Operator `Probe` kind, cloud uptime checks and synthetics
/// (Google Cloud, Datadog, New Relic, CloudWatch, Route 53 health checks),
/// hosted and self-hosted uptime monitors, and agent HTTP checks. Each
/// separator variant of a name is listed.
const SYNTHETIC_MARKERS: &[&str] = &[
    "blackbox",
    "probe_success",
    "probe_http",
    "kind: probe",
    "uptimecheck",
    "uptime-check",
    "uptime_check",
    "uptime check",
    "uptimekuma",
    "uptime-kuma",
    "uptime_kuma",
    "uptime kuma",
    "uptimerobot",
    "uptime-robot",
    "uptime_robot",
    "uptime robot",
    "upptime",
    "gatus",
    "statuscake",
    "pingdom",
    "checkly",
    "synthetics",
    "synthetic-monitoring",
    "synthetic_monitoring",
    "synthetic monitoring",
    "route53_health_check",
    "healthchecks.io",
    "betteruptime",
    "better-uptime",
    "better_uptime",
    "better uptime",
    "betterstack",
    "cronitor",
    "cloudprober",
    "statping",
    "http_check",
    "url_check",
    "monitoring_uptime",
];

/// The commands a scheduled workflow step requests a URL with.
const PROBE_COMMANDS: &[&str] = &["curl", "wget"];

/// Read the synthetic-monitoring facts of the repository at `root`, in a
/// walk that skips vendored and build directories.
pub fn synthetic_monitoring(root: &Path) -> SyntheticMonitoringFacts {
    let mut ingress = BTreeSet::new();
    let mut terraform = BTreeSet::new();
    let mut mentions = BTreeSet::new();
    let mut probes = BTreeSet::new();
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
            if !SYNTHETIC_EXTS.contains(&ext.as_str()) || lock_file(stem) {
                continue;
            }
            let text = read_capped(&path);
            if mentions_synthetic(&text) {
                mentions.insert(rp.clone());
            }
            let production = non_production::path_token(&rp).is_none();
            match ext.as_str() {
                "yaml" | "yml" => {
                    if workflow_file(&rp) && scheduled_probe(&text) {
                        probes.insert(rp);
                    } else if production && !text.contains("{{") && ingress_host(&text) {
                        ingress.insert(rp);
                    }
                }
                "tf" if production && !in_modules(&rp) && terraform_host(&text) => {
                    terraform.insert(rp);
                }
                _ => {}
            }
        }
    }
    let cap = |s: BTreeSet<String>| s.into_iter().take(MAX_PATHS).collect();
    SyntheticMonitoringFacts {
        ingress_hosts: cap(ingress),
        terraform_hosts: cap(terraform),
        synthetic_mentions: cap(mentions),
        scheduled_probes: cap(probes),
        sample_repository: non_production::root_token(root).map(str::to_string),
    }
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

/// Whether config `text` declares or mentions a synthetic or uptime check.
fn mentions_synthetic(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SYNTHETIC_MARKERS.iter().any(|m| lower.contains(m))
}

/// Whether a GitHub Actions workflow runs on a `schedule` trigger and a step
/// of it runs `curl` or `wget`.
fn scheduled_probe(text: &str) -> bool {
    let Ok(doc) = serde_yaml::from_str::<Value>(text) else {
        return false;
    };
    // YAML 1.1 reads a bare `on` key as the boolean true.
    let on = doc
        .get("on")
        .or_else(|| doc.as_mapping().and_then(|m| m.get(Value::Bool(true))));
    if !on
        .and_then(Value::as_mapping)
        .is_some_and(|m| m.contains_key("schedule"))
    {
        return false;
    }
    let Some(jobs) = doc.get("jobs").and_then(Value::as_mapping) else {
        return false;
    };
    jobs.values()
        .filter_map(|job| job.get("steps").and_then(Value::as_sequence))
        .flatten()
        .filter_map(|step| step.get("run").and_then(Value::as_str))
        .any(|run| {
            run.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .any(|word| PROBE_COMMANDS.contains(&word))
        })
}

const CONTROL: &str = "RC-002";
const CONTROL_NAME: &str = "synthetic monitoring";

/// RC-002 from the facts: violates only in a completely walked repository
/// that serves a public host from production config, where no config file
/// mentions a synthetic or uptime check and no scheduled workflow probes it.
/// Abstains otherwise, and never satisfies.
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
    if !s.synthetic_mentions.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "synthetic or uptime check config present ({}); which hosts it checks is not \
                 read",
                s.synthetic_mentions.join(", ")
            ),
            s.synthetic_mentions.clone(),
        );
    }
    if !s.scheduled_probes.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "a scheduled workflow requests a URL ({}); which hosts it checks is not read",
                s.scheduled_probes.join(", ")
            ),
            s.scheduled_probes.clone(),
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
    mk(
        Verdict::Violates,
        format!(
            "{} public host(s) served from production config, and no config file declares or \
             mentions a synthetic or uptime check",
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

    /// The twin: the same endpoints beside any synthetic check abstain.
    #[test]
    fn any_synthetic_check_abstains() {
        for check in [
            (
                "monitoring/probe.yaml",
                "apiVersion: monitoring.coreos.com/v1\nkind: Probe\n",
            ),
            (
                "monitoring/values.yaml",
                "prometheus-blackbox-exporter:\n  enabled: true\n",
            ),
            (
                "infra/uptime.tf",
                "resource \"google_monitoring_uptime_check_config\" \"web\" {}\n",
            ),
            (
                "infra/health.tf",
                "resource \"aws_route53_health_check\" \"web\" {}\n",
            ),
            ("ops/values.yml", "gatus:\n  endpoints: []\n"),
            ("ops/monitors.json", "{\"provider\": \"Uptime Kuma\"}\n"),
            ("ops/checks.toml", "[checkly]\n"),
        ] {
            for endpoint in [INGRESS, ROUTE53] {
                let f = verdict(&[endpoint, check]);
                assert_eq!(f.verdict, Verdict::Abstain, "{check:?}: {f:?}");
                assert!(f.reason.starts_with("synthetic or uptime check"), "{f:?}");
                assert_eq!(f.evidence, [check.0], "{f:?}");
            }
        }
    }

    /// A workflow that requests a URL on a schedule is a hand-rolled uptime
    /// check; the same workflow on push is not.
    #[test]
    fn a_scheduled_curl_abstains() {
        let scheduled = (
            ".github/workflows/ping.yml",
            "on:\n  schedule:\n    - cron: '*/15 * * * *'\njobs:\n  ping:\n    runs-on: \
             ubuntu-latest\n    steps:\n      - run: curl -fsS https://shop.acmeshop.io/\n",
        );
        let f = verdict(&[INGRESS, scheduled]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("a scheduled workflow"), "{f:?}");

        let on_push = (
            scheduled.0,
            &*scheduled
                .1
                .replace("schedule:\n    - cron: '*/15 * * * *'", "push: {}"),
        );
        let f = verdict(&[INGRESS, on_push]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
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
