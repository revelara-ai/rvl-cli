//! RC-002 synthetic-monitoring facts and verdict: whether a repository that
//! serves a public host names a synthetic or uptime check of it anywhere in
//! its config.
//!
//! RETRIEVAL ([`observe`], [`scheduled_probes`]) records four facts:
//!
//! - `endpoint.ingress_hosts`: the literal public hosts of the Kubernetes
//!   `Ingress`, Gateway API `HTTPRoute`, Istio `VirtualService` and Traefik
//!   `IngressRoute` objects in YAML files that hold no template action, in
//!   production paths.
//! - `endpoint.terraform`: the literal public hosts a Terraform DNS record or
//!   domain resource names in `name`, `domain_name` or `zone`, in `.tf` files
//!   in production paths outside any `modules/` directory. A host held in a
//!   variable or a local is not read: a module library or a template set
//!   names no endpoint of its own.
//! - `synthetic.mentions`: config files that name a synthetic or uptime
//!   check ([`CHECK_TOKENS`]).
//! - `synthetic.scheduled_probes`: GitHub Actions workflows that run on a
//!   `schedule` and call `curl` or `wget`, a hand-made uptime check.
//!
//! JUDGEMENT ([`evaluate`]) violates only when a public host is served, no
//! config file names a check, no scheduled workflow probes, the repository
//! is not sample material and the walk was complete. A named check is not
//! read as a satisfaction: whether it covers the host is a judgement, so the
//! rule abstains.
//!
//! A path is production unless `rvl_config::non_production::path_token`
//! names it; a host is literal and public by [`public_host`].

use crate::error_reporting::{not_ours, MAX_PATHS};
use crate::inventory::read_capped;
use crate::{RepoStructure, StructureFinding};
use rvl_config::non_production;
use rvl_core::Verdict;
use serde::{Deserialize, Serialize};
use serde_yaml::Value;
use std::collections::BTreeSet;
use std::path::Path;

/// One literal public host and the file that serves it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct PublicHost {
    /// Repo-relative path of the file.
    pub path: String,
    /// The host, lower-cased.
    pub host: String,
}

/// Where the repository serves a public host (RC-002). Each list is sorted
/// and holds at most [`MAX_PATHS`] entries; empty when none was found.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointFacts {
    /// Hosts of ingress-like objects in production YAML.
    #[serde(default)]
    pub ingress_hosts: Vec<PublicHost>,
    /// Hosts of Terraform DNS record and domain resources in production
    /// `.tf` files outside `modules/`.
    #[serde(default)]
    pub terraform: Vec<PublicHost>,
}

impl EndpointFacts {
    /// Whether either class found a public host.
    pub fn any(&self) -> bool {
        !self.ingress_hosts.is_empty() || !self.terraform.is_empty()
    }
}

/// What the repository says about checking its public hosts (RC-002):
/// repo-relative paths, sorted, at most [`MAX_PATHS`] per list.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyntheticFacts {
    /// Config files that name a synthetic or uptime check.
    #[serde(default)]
    pub mentions: Vec<String>,
    /// GitHub Actions workflows with a `schedule` trigger whose steps run
    /// `curl` or `wget`.
    #[serde(default)]
    pub scheduled_probes: Vec<String>,
}

/// Ingress-like kinds whose hosts the walk reads.
const INGRESS_KINDS: &[&str] = &["Ingress", "HTTPRoute", "VirtualService", "IngressRoute"];

/// Terraform resources that publish a DNS name or a custom domain. A load
/// balancer or a CDN distribution names no host of its own and is left out.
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
const HOST_ATTRS: &[&str] = &["name", "domain_name", "zone"];

/// Host labels that mark a documentation, placeholder, private or
/// local-cluster name: a host with any of them as a whole label is not a
/// public endpoint.
const PLACEHOLDER_LABELS: &[&str] = &[
    "example",
    "test",
    "local",
    "localhost",
    "internal",
    "invalid",
    "lan",
    "home",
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
    "lab",
];

/// Label prefixes of a name the reader is told to replace (`your-org`).
const PLACEHOLDER_LABEL_PREFIXES: &[&str] = &["your-"];

/// Text anywhere in a host that marks it a placeholder.
const PLACEHOLDER_TEXT: &[&str] = &[
    "chart-example",
    "changeme",
    "placeholder",
    "sample",
    "dummy",
    "myapp",
];

/// Lower-cased text that names a synthetic or uptime check: a blackbox or
/// Prometheus probe, a cloud uptime check or health check, a hosted uptime
/// service, or a self-hosted uptime monitor. Matched as substrings.
const CHECK_TOKENS: &[&str] = &[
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
    "betterstack",
    "better-uptime",
    "better_uptime",
    "better uptime",
    "cronitor",
    "cloudprober",
    "statping",
    "http_check",
    "url_check",
    "monitoring_uptime",
];

/// Extensions of the config files read for [`CHECK_TOKENS`].
const CONFIG_EXTS: &[&str] = &[
    "yaml", "yml", "tf", "tfvars", "json", "jsonnet", "toml", "hcl", "tpl",
];

/// The commands a scheduled workflow probes a host with.
const PROBE_COMMANDS: &[&str] = &["curl", "wget"];

/// The RC-002 facts, accumulated over the walk.
#[derive(Default)]
pub(crate) struct Acc {
    ingress: BTreeSet<PublicHost>,
    terraform: BTreeSet<PublicHost>,
    mentions: BTreeSet<String>,
}

impl Acc {
    pub(crate) fn finish(self) -> (EndpointFacts, Vec<String>) {
        let endpoint = EndpointFacts {
            ingress_hosts: self.ingress.into_iter().take(MAX_PATHS).collect(),
            terraform: self.terraform.into_iter().take(MAX_PATHS).collect(),
        };
        (
            endpoint,
            self.mentions.into_iter().take(MAX_PATHS).collect(),
        )
    }
}

/// Record what the file at repo-relative `rp` says about public hosts and
/// their checks.
pub(crate) fn observe(path: &Path, rp: &str, name: &str, ext: &str, acc: &mut Acc) {
    if !CONFIG_EXTS.contains(&ext) || lock_file(name) {
        return;
    }
    let text = read_capped(path);
    let lower = text.to_ascii_lowercase();
    if CHECK_TOKENS.iter().any(|t| lower.contains(t)) {
        acc.mentions.insert(rp.to_string());
    }
    if not_ours(rp) || non_production::path_token(rp).is_some() {
        return;
    }
    let add = |set: &mut BTreeSet<PublicHost>, host: String| {
        set.insert(PublicHost {
            path: rp.to_string(),
            host,
        });
    };
    match ext {
        "yaml" | "yml" if !text.contains("{{") => {
            for host in ingress_hosts(&text) {
                add(&mut acc.ingress, host);
            }
        }
        "tf" if !rp.split('/').rev().skip(1).any(|d| d == "modules") => {
            for host in terraform_hosts(&text) {
                add(&mut acc.terraform, host);
            }
        }
        _ => {}
    }
}

/// A lock file: its stem ends in `lock` after a separator
/// (`package-lock.json`, `.terraform.lock.hcl`).
fn lock_file(name: &str) -> bool {
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let stem = stem.to_ascii_lowercase();
    ["-lock", ".lock", "_lock"]
        .iter()
        .any(|s| stem.ends_with(s))
}

/// Whether `host` is a literal public name: no wildcard, no placeholder
/// character, at least two labels with an alphabetic top-level label, and
/// no label or text that marks a documentation, private or local name.
pub(crate) fn public_host(host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.starts_with('*') || non_production::placeholder_name(&host) {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let tld = labels.last().copied().unwrap_or("");
    labels.len() >= 2
        && labels.iter().all(|l| !l.is_empty())
        && tld.chars().all(|c| c.is_ascii_alphabetic())
        && !labels.iter().any(|l| {
            PLACEHOLDER_LABELS.contains(l)
                || PLACEHOLDER_LABEL_PREFIXES.iter().any(|p| l.starts_with(p))
        })
        && !PLACEHOLDER_TEXT.iter().any(|t| host.contains(t))
}

/// The public hosts of the ingress-like objects in a YAML file. A file
/// that does not parse as YAML names none.
fn ingress_hosts(text: &str) -> Vec<String> {
    use serde::Deserialize as _;
    if !INGRESS_KINDS.iter().any(|k| text.contains(k)) {
        return Vec::new();
    }
    let mut hosts = Vec::new();
    for doc in serde_yaml::Deserializer::from_str(text) {
        let Ok(v) = Value::deserialize(doc) else {
            break;
        };
        let spec = v.get("spec");
        let strs = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        };
        let seq = |key| {
            spec.and_then(|s| s.get(key))
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
        };
        let found: Vec<String> = match v.get("kind").and_then(Value::as_str) {
            Some("Ingress") => seq("rules")
                .filter_map(|r| r.get("host").and_then(Value::as_str))
                .map(str::to_string)
                .collect(),
            Some("HTTPRoute") => strs(spec.and_then(|s| s.get("hostnames"))),
            Some("VirtualService") => strs(spec.and_then(|s| s.get("hosts"))),
            Some("IngressRoute") => seq("routes")
                .filter_map(|r| r.get("match").and_then(Value::as_str))
                .flat_map(traefik_hosts)
                .collect(),
            _ => Vec::new(),
        };
        hosts.extend(found.into_iter().filter(|h| public_host(h)));
    }
    hosts
        .into_iter()
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect()
}

/// The arguments of each `Host(...)` matcher of a Traefik route rule:
/// ``Host(`a.org`) && PathPrefix(`/api`)``, ``Host(`a.org`, `b.org`)``.
/// `HostRegexp` and `HostSNI` name no literal host.
fn traefik_hosts(rule: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = rule;
    while let Some(i) = rest.find("Host(") {
        let args = &rest[i + "Host(".len()..];
        let end = args.find(')').unwrap_or(args.len());
        out.extend(
            args[..end]
                .split(',')
                .map(|a| a.trim().trim_matches(|c| c == '`' || c == '"' || c == '\''))
                .filter(|a| !a.is_empty())
                .map(str::to_string),
        );
        rest = &args[end..];
    }
    out
}

/// The literal public hosts the [`DNS_RESOURCES`] blocks of a Terraform
/// file name in a [`HOST_ATTRS`] attribute. A line scan: a block opens on
/// a `resource "<type>" "<name>" {` line, and only its own top-level
/// attributes are read.
fn terraform_hosts(text: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut depth = 0i32;
    let mut in_dns = false;
    for line in text.lines() {
        let t = line.trim();
        if depth == 0 {
            in_dns = resource_type(t).is_some_and(|ty| DNS_RESOURCES.contains(&ty));
        } else if in_dns && depth == 1 {
            if let Some(host) = literal_host_attr(t) {
                hosts.push(host);
            }
        }
        depth += brace_delta(line);
        if depth <= 0 {
            depth = 0;
            in_dns = false;
        }
    }
    hosts
}

/// The type of a `resource "<type>" "<name>"` line.
fn resource_type(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("resource")?.trim_start();
    let rest = rest.strip_prefix('"')?;
    rest.split_once('"').map(|(ty, _)| ty)
}

/// The host of a `<attr> = "<host>"` line, when the attribute is one of
/// [`HOST_ATTRS`] and its value a quoted [`public_host`] with no
/// interpolation.
fn literal_host_attr(line: &str) -> Option<String> {
    let (key, value) = line.split_once('=')?;
    if !HOST_ATTRS.contains(&key.trim()) {
        return None;
    }
    let value = value.trim().strip_prefix('"')?;
    let (host, _) = value.split_once('"')?;
    (!host.contains("${") && public_host(host))
        .then(|| host.trim_end_matches('.').to_ascii_lowercase())
}

/// The braces a line of HCL opens minus those it closes, outside strings
/// and comments.
fn brace_delta(line: &str) -> i32 {
    let mut delta = 0;
    let mut in_string = false;
    let mut prev = '\0';
    for c in line.chars() {
        match c {
            '"' if prev != '\\' => in_string = !in_string,
            '#' if !in_string => break,
            '/' if !in_string && prev == '/' => break,
            '{' if !in_string => delta += 1,
            '}' if !in_string => delta -= 1,
            _ => {}
        }
        prev = c;
    }
    delta
}

/// The workflows, by repo-relative path, that run on a `schedule` trigger
/// and call [`PROBE_COMMANDS`] in a step: sorted, at most [`MAX_PATHS`].
pub(crate) fn scheduled_probes(workflows: &[(String, Value)]) -> Vec<String> {
    let mut out: Vec<String> = workflows
        .iter()
        .filter(|(_, doc)| scheduled(doc) && probes(doc))
        .map(|(rp, _)| rp.clone())
        .collect();
    out.sort();
    out.truncate(MAX_PATHS);
    out
}

fn scheduled(doc: &Value) -> bool {
    // YAML 1.1 reads a bare `on` key as the boolean true.
    let on = doc
        .get("on")
        .or_else(|| doc.as_mapping().and_then(|m| m.get(Value::Bool(true))));
    on.and_then(|on| on.get("schedule")).is_some()
}

fn probes(doc: &Value) -> bool {
    let jobs = doc.get("jobs").and_then(Value::as_mapping);
    jobs.into_iter()
        .flat_map(|j| j.values())
        .filter_map(|job| job.get("steps").and_then(Value::as_sequence))
        .flatten()
        .filter_map(|step| step.get("run").and_then(Value::as_str))
        .any(|run| {
            run.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .any(|w| PROBE_COMMANDS.contains(&w))
        })
}

const CONTROL: &str = "RC-002";
const CONTROL_NAME: &str = "synthetic monitoring";

/// What the violation's absence claim searched.
const SEARCHED: &str =
    "no YAML, Terraform, JSON, jsonnet, TOML, HCL or template config file names \
                        a synthetic or uptime check (a blackbox probe, a cloud uptime check, a \
                        hosted or self-hosted uptime monitor), and no scheduled GitHub Actions \
                        workflow runs curl or wget";

/// RC-002 from the facts. Violates on a public host with no check named
/// anywhere in a completely walked tree of a repository that is not sample
/// material; abstains otherwise, and on a named check too, whose coverage of
/// the host is not read.
pub(crate) fn evaluate(facts: &RepoStructure) -> StructureFinding {
    let mk = |verdict, reason: String, evidence: Vec<String>| StructureFinding {
        control: CONTROL,
        control_name: CONTROL_NAME,
        verdict,
        reason,
        evidence,
        fix: "add a synthetic or uptime check of each public host (a blackbox exporter Probe, a \
              cloud uptime check, a hosted uptime monitor) and alert on its failures"
            .into(),
        severity: "medium",
        weak: false,
    };
    let e = &facts.endpoint;
    let s = &facts.synthetic;
    if !e.any() {
        return mk(
            Verdict::Abstain,
            "no literal public host in a production ingress, route or Terraform DNS record: \
             no endpoint of the repository's own to check"
                .into(),
            vec![],
        );
    }
    if let Some(token) = &facts.sample_repository {
        return mk(
            Verdict::Abstain,
            format!("non-production repository: {token}"),
            vec![],
        );
    }
    if !s.mentions.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "a synthetic or uptime check is named ({}); whether it checks the public hosts \
                 is not read",
                s.mentions.join(", ")
            ),
            s.mentions.clone(),
        );
    }
    if !s.scheduled_probes.is_empty() {
        return mk(
            Verdict::Abstain,
            format!(
                "a scheduled workflow runs curl or wget ({}): a possible uptime check",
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
    let hosts: Vec<&PublicHost> = e.ingress_hosts.iter().chain(&e.terraform).collect();
    let mut evidence: Vec<String> = hosts.iter().map(|h| h.path.clone()).collect();
    evidence.sort();
    evidence.dedup();
    mk(
        Verdict::Violates,
        format!(
            "public host(s) served ({}) and {SEARCHED}",
            hosts
                .iter()
                .map(|h| format!("{} in {}", h.host, h.path))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        evidence,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The inventory of a tree of `(path, text)` files, its root named
    /// `name`.
    fn facts_in(name: &str, files: &[(&str, &str)]) -> RepoStructure {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(name);
        for (rp, text) in files {
            let path = root.join(rp);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        crate::inventory(&root)
    }

    fn judge(files: &[(&str, &str)]) -> StructureFinding {
        evaluate(&facts_in("svc", files))
    }

    const INGRESS: (&str, &str) = (
        "deploy/ingress.yaml",
        "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\nspec:\n  \
         rules:\n    - host: shop.acmeparts.io\n      http: {}\n",
    );

    const ROUTE53: (&str, &str) = (
        "infra/dns.tf",
        "resource \"aws_route53_record\" \"api\" {\n  zone_id = aws_route53_zone.main.zone_id\n  \
         name    = \"api.acmeparts.io\"\n  type    = \"A\"\n  alias {\n    name = aws_lb.api.dns_name\n  \
         }\n}\n",
    );

    const PROBE: (&str, &str) = (
        "deploy/probe.yaml",
        "apiVersion: monitoring.coreos.com/v1\nkind: Probe\nmetadata:\n  name: shop\n",
    );

    #[test]
    fn an_ingress_host_with_no_check_violates_and_a_probe_abstains() {
        let f = judge(&[INGRESS]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert_eq!(f.evidence, ["deploy/ingress.yaml"]);
        assert!(f.reason.contains("shop.acmeparts.io"), "{f:?}");

        let f = judge(&[INGRESS, PROBE]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert_eq!(f.evidence, ["deploy/probe.yaml"]);
    }

    #[test]
    fn a_terraform_dns_host_with_no_check_violates_and_an_uptime_check_abstains() {
        let f = judge(&[ROUTE53]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
        assert_eq!(f.evidence, ["infra/dns.tf"]);

        let check = (
            "infra/monitoring.tf",
            "resource \"google_monitoring_uptime_check_config\" \"api\" {}\n",
        );
        let f = judge(&[ROUTE53, check]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
    }

    #[test]
    fn a_terraform_host_in_a_variable_or_a_module_is_no_endpoint() {
        let var = (
            "infra/dns.tf",
            "resource \"aws_route53_record\" \"api\" {\n  name = var.domain\n}\n",
        );
        let interpolated = (
            "infra/dns.tf",
            "resource \"aws_route53_record\" \"api\" {\n  name = \"api.${var.domain}\"\n}\n",
        );
        let in_module = ("modules/dns/main.tf", ROUTE53.1);
        let lb = (
            "infra/lb.tf",
            "resource \"aws_lb\" \"api\" {\n  name = \"api.acmeparts.io\"\n}\n",
        );
        for files in [[var], [interpolated], [in_module], [lb]] {
            let f = judge(&files);
            assert_eq!(f.verdict, Verdict::Abstain, "{files:?}: {f:?}");
            assert!(f.reason.starts_with("no literal public host"), "{f:?}");
        }
    }

    #[test]
    fn each_ingress_kind_names_its_hosts() {
        let route = "kind: HTTPRoute\nspec:\n  hostnames: [\"a.acmeparts.io\"]\n";
        let vs = "kind: VirtualService\nspec:\n  hosts:\n    - b.acmeparts.io\n    - reviews\n";
        let traefik = "kind: IngressRoute\nspec:\n  routes:\n    - match: Host(`c.acmeparts.io`) \
                       && PathPrefix(`/api`)\n";
        assert_eq!(ingress_hosts(route), ["a.acmeparts.io"]);
        assert_eq!(ingress_hosts(vs), ["b.acmeparts.io"]);
        assert_eq!(ingress_hosts(traefik), ["c.acmeparts.io"]);
        assert_eq!(
            traefik_hosts("Host(`a.org`, `b.org`) || HostRegexp(`{x:.+}`)"),
            ["a.org", "b.org"]
        );
    }

    #[test]
    fn a_placeholder_private_or_wildcard_host_is_not_public() {
        for host in [
            "chart-example.local",
            "app.example.com",
            "*.acmeparts.io",
            "api.your-coop.org",
            "grafana.uma.lab",
            "web.default.svc.cluster.local",
            "10.0.0.1",
            "localhost",
            "${HOST}",
            "app.127.0.0.1.nip.io",
            "myapp.acmeparts.io",
        ] {
            assert!(!public_host(host), "{host}");
        }
        for host in [
            "shop.acmeparts.io",
            "API.AcmeParts.io.",
            "status.acmeparts.co.uk",
        ] {
            assert!(public_host(host), "{host}");
        }
    }

    #[test]
    fn a_templated_or_non_production_ingress_is_no_endpoint() {
        let templated = (
            "chart/templates/ingress.yaml",
            "kind: Ingress\nspec:\n  rules:\n    - host: {{ .Values.host }}\n",
        );
        let example = ("examples/ingress.yaml", INGRESS.1);
        for file in [templated, example] {
            let f = judge(&[file]);
            assert_eq!(f.verdict, Verdict::Abstain, "{file:?}: {f:?}");
            assert!(f.reason.starts_with("no literal public host"), "{f:?}");
        }
    }

    #[test]
    fn a_scheduled_curl_workflow_abstains() {
        let wf = (
            ".github/workflows/ping.yml",
            "on:\n  schedule:\n    - cron: '*/5 * * * *'\njobs:\n  ping:\n    runs-on: ubuntu-latest\n    \
             steps:\n      - run: curl -fsS https://shop.acmeparts.io/health\n",
        );
        let f = judge(&[INGRESS, wf]);
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert_eq!(f.evidence, [".github/workflows/ping.yml"]);

        // The same curl on a push trigger is no uptime check.
        let push = (
            wf.0,
            &*wf.1
                .replace("schedule:\n    - cron: '*/5 * * * *'", "push: {}"),
        );
        let f = judge(&[INGRESS, push]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }

    #[test]
    fn a_sample_repository_abstains() {
        let f = evaluate(&facts_in("k8s-examples", &[INGRESS]));
        assert_eq!(f.verdict, Verdict::Abstain, "{f:?}");
        assert!(f.reason.starts_with("non-production repository"), "{f:?}");
    }

    #[test]
    fn a_lock_file_names_no_check() {
        let lock = ("package-lock.json", "{\"blackbox\": 1}");
        assert!(lock_file(lock.0) && lock_file(".terraform.lock.hcl"));
        assert!(!lock_file("clock.yaml"));
        let f = judge(&[INGRESS, lock]);
        assert_eq!(f.verdict, Verdict::Violates, "{f:?}");
    }
}
