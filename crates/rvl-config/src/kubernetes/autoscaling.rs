//! The autoscaling facts: whether an autoscaler can scale at all, how fast it
//! gives capacity back, whether its utilization target has a request to
//! divide by, and whether a workload that serves traffic can drop to one copy.
//!
//! Kubernetes (format `kubernetes`), one row per autoscaler, anchored to the
//! autoscaler's file:
//!
//!   * `autoscaler.bounds-equal` (`hpa:<name>` and `scaledobject:<name>`):
//!     `true` when the minimum and maximum replica counts are equal (an
//!     absent HPA minimum is `1`, an absent ScaledObject minimum `0` and
//!     maximum `100`), else `false`. Equal bounds pin the replica count: the
//!     autoscaler never acts.
//!   * `hpa.scale-down-stabilization`: the authored
//!     `spec.behavior.scaleDown.stabilizationWindowSeconds`, else the
//!     documented default `300`. At `0` the HPA removes copies on the first
//!     dip of the metric.
//!   * `scaledobject.cooldown-period`: the authored `spec.cooldownPeriod`,
//!     else the documented default `300`.
//!   * `hpa.utilization-unrequested`: the resources (`cpu`, `memory`, comma
//!     separated) the HPA targets by `Utilization` that no container of the
//!     target workload requests or limits (a limit alone sets the request),
//!     else `none`. Utilization is a share of the request: without one the
//!     HPA cannot compute it and does not scale.
//!   * `autoscaler.floor-of-one` (`hpa:<name>`): `routed` when the minimum is
//!     `1` and a route (an Ingress, a Gateway API route, a mesh or proxy
//!     route) names a Service that selects the workload, or such a Service
//!     is a `LoadBalancer`; `budgeted` when the minimum is `1` and a
//!     PodDisruptionBudget selects the workload; `unexposed` when the
//!     minimum is `1` and neither holds; `above-one` or `zero` otherwise.
//!     One copy behind a route is an outage for the time a node drain or a
//!     crash takes to replace it.
//!
//! The joins read the YAML files of the autoscaler's directory tree, and of
//! its parent directory's tree when the workload is not in the first:
//! autoscaler to workload by `scaleTargetRef` kind and name, workload to
//! Service by the Service selector as a subset of the pod labels, Service to
//! route by the Service name in the route spec, workload to
//! PodDisruptionBudget by `matchLabels`.
//!
//! Terraform (format `terraform`), one row per `aws_autoscaling_group` or
//! `aws_appautoscaling_target` that a scaling policy of its directory
//! references (a group without a policy does not autoscale, and emits
//! nothing), unit `resource:<type>.<name>`:
//!
//!   * `autoscaler.bounds-equal`: `true` when the literal minimum and
//!     maximum are equal, else `false`.
//!   * `autoscaler.floor-of-one`: `load-balanced` when the minimum is `1`
//!     and the group has target groups, load balancers or an attachment, or
//!     the ECS service the target names has a `load_balancer` block;
//!     `no-load-balancer` when the minimum is `1` and none is found;
//!     `above-one` or `zero` otherwise.
//!
//! A row is carried [`crate::UNDECIDED_PREFIX`] and the reason when the
//! autoscaler is not a whole one deployed as committed: a non-production
//! path, object name or namespace, a vendored tree, a patch fragment (an HPA
//! without `maxReplicas` is one: the field is required), a file that does
//! not parse, a bound that is not an integer (a template), a paused
//! ScaledObject, a reusable Terraform module. A row that needs the workload
//! is undecided as well when the workload is not in the tree, is defined
//! more than once, is also defined in a patch (which can add the requests),
//! or the tree is too large to read. As for the rest of the family, a file
//! under a non-production path or in a sample repository emits nothing.

use crate::non_production as np;
use crate::{ConfigPacket, ProvenanceStep, Resolution, Retrieved};
use serde_yaml::{Mapping, Value};
use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::path::Path;

/// Whether the minimum and maximum replica counts are equal.
pub(super) const BOUNDS_EQUAL_KEY: &str = "autoscaler.bounds-equal";

/// Whether a workload that serves traffic can drop to one copy.
pub(super) const FLOOR_OF_ONE_KEY: &str = "autoscaler.floor-of-one";

/// How long an HPA waits before it removes copies.
pub(super) const SCALE_DOWN_KEY: &str = "hpa.scale-down-stabilization";

/// The utilization targets no container request backs.
pub(super) const UNREQUESTED_KEY: &str = "hpa.utilization-unrequested";

/// How long KEDA waits after the last trigger before it scales to zero.
pub(super) const COOLDOWN_KEY: &str = "scaledobject.cooldown-period";

/// The documented default of the HPA scale-down window and of the KEDA
/// cooldown period, in seconds.
const DEFAULT_WINDOW_SECONDS: &str = "300";

/// The documented ScaledObject replica bounds when they are absent.
const KEDA_DEFAULT_MIN: i64 = 0;
const KEDA_DEFAULT_MAX: i64 = 100;

/// The annotations that pause a ScaledObject: KEDA does not act on it.
const KEDA_PAUSED_ANNOTATIONS: &[&str] = &[
    "autoscaling.keda.sh/paused",
    "autoscaling.keda.sh/paused-replicas",
];

/// Path, object-name and namespace tokens that mark an autoscaler as
/// retired, local or a load or failure exercise, on top of the shared
/// non-production classifier ([`np::path_token`]).
const AUTOSCALING_NON_PRODUCTION_TOKENS: &[&str] = &[
    "archive",
    "archived",
    "deprecated",
    "disabled",
    "unused",
    "obsolete",
    "attic",
    "old",
    "legacy",
    "k3d",
    "bench",
    "benchmark",
    "benchmarks",
    "loadtest",
    "chaos",
];

/// First path segments of a tree another project wrote.
const VENDORED_FIRST_SEGMENTS: &[&str] = &["vendor", "third_party", "node_modules"];

/// A directory of kustomize patches, on top of the shared fragment test
/// ([`np::patch_fragment`]).
const PATCH_DIRS: &[&str] = &["patch"];

/// Kinds that route traffic to a Service named in their spec: Ingress,
/// Gateway API routes, Istio, Traefik, OpenShift and Contour routes.
const ROUTE_KINDS: &[&str] = &[
    "Ingress",
    "HTTPRoute",
    "GRPCRoute",
    "VirtualService",
    "IngressRoute",
    "Route",
    "HTTPProxy",
];

/// The fields of a route spec that name a backend Service.
const ROUTE_SERVICE_FIELDS: &[&str] = &["name", "serviceName", "host"];

/// The resources whose `Utilization` target divides by a container request.
const REQUESTED_RESOURCES: &[&str] = &["cpu", "memory"];

/// A directory tree with more YAML files than this is a generated or
/// monorepo tree the joins do not read.
const MAX_SCOPE_FILES: usize = 300;

/// One YAML file of the repository, parsed on first use.
struct YamlFile {
    rel: String,
    text: String,
    /// The documents, and whether the file failed to parse. A templated
    /// file has none: no committed input renders it here.
    docs: OnceCell<(Vec<Value>, bool)>,
}

impl YamlFile {
    fn docs(&self) -> &(Vec<Value>, bool) {
        self.docs.get_or_init(|| {
            if self.text.contains("{{") {
                (Vec::new(), false)
            } else {
                super::manifest::parse_docs(&self.text)
            }
        })
    }
}

/// The YAML files of a repository, path-sorted.
struct Tree<'a> {
    root: &'a Path,
    files: Vec<YamlFile>,
}

/// A workload an autoscaler targets, found in its tree.
struct Workload<'a> {
    doc: &'a Value,
    /// The directory tree it was found in: its Services, routes and budgets
    /// are read from there.
    scope: String,
}

impl<'a> Tree<'a> {
    fn read(root: &'a Path) -> Self {
        let mut files: Vec<YamlFile> = crate::walk(root)
            .flatten()
            .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
            .filter(|e| {
                let name = e.file_name().to_string_lossy();
                name.ends_with(".yaml") || name.ends_with(".yml")
            })
            .filter_map(|e| {
                let text = std::fs::read_to_string(e.path()).ok()?;
                Some(YamlFile {
                    rel: crate::repo_relative(root, e.path()),
                    text,
                    docs: OnceCell::new(),
                })
            })
            .collect();
        files.sort_by(|a, b| a.rel.cmp(&b.rel));
        Self { root, files }
    }

    /// The files under the directory `dir` ("" for the whole repository).
    fn under(&self, dir: &str) -> Vec<&YamlFile> {
        self.files
            .iter()
            .filter(|f| {
                dir.is_empty()
                    || f.rel
                        .strip_prefix(dir)
                        .is_some_and(|rest| rest.starts_with('/'))
            })
            .collect()
    }

    /// The documents of the files under `dir` of one of `kinds`.
    fn docs_of<'s>(
        &'s self,
        dir: &'s str,
        kinds: &'s [&'s str],
    ) -> impl Iterator<Item = &'s Value> {
        self.under(dir)
            .into_iter()
            .flat_map(|f| f.docs().0.iter())
            .filter(move |d| str_at(d, &["kind"]).is_some_and(|k| kinds.contains(&k)))
    }

    /// The one whole definition of the `kind` named `name`, in the tree of
    /// `dir` or else of its parent; the reason it cannot be read otherwise.
    fn workload(&self, dir: &str, kind: &str, name: &str) -> Result<Workload<'_>, String> {
        let parent = dir.rsplit_once('/').map_or("", |(up, _)| up);
        let scopes = if dir.is_empty() {
            vec![dir]
        } else {
            vec![dir, parent]
        };
        for scope in scopes {
            let files = self.under(scope);
            if files.len() > MAX_SCOPE_FILES {
                return Err("the directory tree is too large to join the workload".into());
            }
            let mut whole = Vec::new();
            for file in files {
                for doc in &file.docs().0 {
                    if str_at(doc, &["kind"]) != Some(kind)
                        || str_at(doc, &["metadata", "name"]) != Some(name)
                    {
                        continue;
                    }
                    if fragment(Some(self.root), &file.rel) || containers(doc).is_empty() {
                        return Err(format!(
                            "{kind} {name} is also defined in a patch, which can change it"
                        ));
                    }
                    whole.push(doc);
                }
            }
            match whole.as_slice() {
                [] => continue,
                [doc] => {
                    return Ok(Workload {
                        doc,
                        scope: scope.to_string(),
                    })
                }
                _ => return Err(format!("{kind} {name} is defined more than once")),
            }
        }
        Err(format!(
            "{kind} {name} is not defined in the autoscaler's directory or its parent"
        ))
    }

    /// How the workload is exposed: by a route or a load balancer, by a
    /// disruption budget, or neither.
    fn exposure(&self, workload: &Workload) -> &'static str {
        let labels = pod_labels(workload.doc);
        let scope = workload.scope.as_str();
        let services: Vec<&Value> = self
            .docs_of(scope, &["Service"])
            .filter(|svc| {
                at(svc, &["spec", "selector"])
                    .and_then(Value::as_mapping)
                    .is_some_and(|sel| subset(sel, &labels))
            })
            .collect();
        let routed = services.iter().any(|svc| {
            if str_at(svc, &["spec", "type"]) == Some("LoadBalancer") {
                return true;
            }
            let Some(name) = str_at(svc, &["metadata", "name"]) else {
                return false;
            };
            self.docs_of(scope, ROUTE_KINDS).any(|route| {
                let mesh = str_at(route, &["kind"]) == Some("VirtualService");
                at(route, &["spec"]).is_some_and(|spec| names_service(spec, name, mesh))
            })
        });
        if routed {
            return "routed";
        }
        let budgeted = self.docs_of(scope, &["PodDisruptionBudget"]).any(|pdb| {
            at(pdb, &["spec", "selector", "matchLabels"])
                .and_then(Value::as_mapping)
                .is_some_and(|sel| subset(sel, &labels))
        });
        if budgeted {
            "budgeted"
        } else {
            "unexposed"
        }
    }
}

fn at<'v>(v: &'v Value, path: &[&str]) -> Option<&'v Value> {
    super::manifest::dig(v, path)
}

fn str_at<'v>(v: &'v Value, path: &[&str]) -> Option<&'v str> {
    at(v, path).and_then(Value::as_str)
}

/// An integer bound: `Ok(None)` when absent, `Err` when it is not an
/// integer (a template or an environment variable).
fn int_at(v: &Value, path: &[&str]) -> Result<Option<i64>, ()> {
    match at(v, path) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n.as_i64().map(Some).ok_or(()),
        Some(_) => Err(()),
    }
}

/// A label value as a selector compares it.
fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The pod template labels of a workload.
fn pod_labels(doc: &Value) -> BTreeMap<String, String> {
    at(doc, &["spec", "template", "metadata", "labels"])
        .and_then(Value::as_mapping)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((scalar(k)?, scalar(v)?)))
        .collect()
}

/// Whether a non-empty selector is a subset of `labels`.
fn subset(selector: &Mapping, labels: &BTreeMap<String, String>) -> bool {
    !selector.is_empty()
        && selector.iter().all(|(k, v)| match (scalar(k), scalar(v)) {
            (Some(k), Some(v)) => labels.get(&k) == Some(&v),
            _ => false,
        })
}

/// Whether a route spec names the Service `name` as a backend. A mesh
/// route's `host` may be the Service's in-cluster domain name.
fn names_service(v: &Value, name: &str, mesh: bool) -> bool {
    match v {
        Value::Mapping(m) => m.iter().any(|(k, v)| {
            let field = k
                .as_str()
                .is_some_and(|k| ROUTE_SERVICE_FIELDS.contains(&k));
            let named = field
                && v.as_str().is_some_and(|s| {
                    s == name
                        || (mesh
                            && k.as_str() == Some("host")
                            && s.strip_prefix(name).is_some_and(|r| r.starts_with('.')))
                });
            named || names_service(v, name, mesh)
        }),
        Value::Sequence(s) => s.iter().any(|v| names_service(v, name, mesh)),
        _ => false,
    }
}

/// The containers of a workload's pod template.
fn containers(doc: &Value) -> &[Value] {
    at(doc, &["spec", "template", "spec", "containers"])
        .and_then(Value::as_sequence)
        .map_or(&[], Vec::as_slice)
}

/// Whether some container requests or limits `resource`.
fn requested(doc: &Value, resource: &str) -> bool {
    containers(doc).iter().any(|c| {
        ["requests", "limits"]
            .into_iter()
            .any(|side| at(c, &["resources", side, resource]).is_some_and(|v| !v.is_null()))
    })
}

/// The resources an HPA targets by utilization: `Utilization` metric
/// targets, `targetAverageUtilization`, `targetCPUUtilizationPercentage`,
/// and the CPU target an `autoscaling/v1` HPA always has.
fn utilization_resources(doc: &Value) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    let v1 = str_at(doc, &["apiVersion"]) == Some("autoscaling/v1");
    if v1 || at(doc, &["spec", "targetCPUUtilizationPercentage"]).is_some() {
        out.push("cpu");
    }
    for metric in at(doc, &["spec", "metrics"])
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
    {
        let Some(resource) = at(metric, &["resource"]) else {
            continue;
        };
        let utilization = str_at(resource, &["target", "type"]) == Some("Utilization")
            || at(resource, &["targetAverageUtilization"]).is_some();
        if let Some(name) = str_at(resource, &["name"]) {
            if let Some(r) = REQUESTED_RESOURCES.iter().find(|r| **r == name) {
                if utilization && !out.contains(r) {
                    out.push(r);
                }
            }
        }
    }
    out.sort_unstable();
    out
}

/// Whether a whole token of `value` (split on every non-alphanumeric
/// character, lower-cased) is one of [`AUTOSCALING_NON_PRODUCTION_TOKENS`].
fn autoscaling_token(value: &str) -> Option<&'static str> {
    value
        .split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .find_map(|t| {
            AUTOSCALING_NON_PRODUCTION_TOKENS
                .iter()
                .copied()
                .find(|w| *w == t)
        })
}

/// Whether the YAML file at `rel` is a kustomize patch fragment.
fn fragment(root: Option<&Path>, rel: &str) -> bool {
    let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    np::patch_fragment(root, rel) || dir.split('/').any(|seg| PATCH_DIRS.contains(&seg))
}

/// Why the autoscaling rows of the file at `rel` are not judged: a
/// retired or local tree, or a vendored one.
fn path_abstain(rel: &str) -> Option<String> {
    let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    if let Some(token) = autoscaling_token(dir).or_else(|| autoscaling_token(stem)) {
        return Some(format!("non-production path: {token}"));
    }
    let first = rel.split('/').next().unwrap_or(rel);
    if rel.contains('/') && VENDORED_FIRST_SEGMENTS.contains(&first) {
        return Some(format!("a vendored tree: {first}"));
    }
    None
}

/// Why the autoscaler `doc` is not judged as a whole object deployed as
/// committed, or `None` when it is.
fn object_abstain(root: &Path, rel: &str, doc: &Value, failed: bool) -> Option<String> {
    if let Some(why) = path_abstain(rel) {
        return Some(why);
    }
    for field in ["name", "namespace"] {
        if let Some(value) = str_at(doc, &["metadata", field]) {
            if let Some(t) = np::path_token(value).or_else(|| autoscaling_token(value)) {
                return Some(format!("non-production {field}: {t}"));
            }
        }
    }
    if str_at(doc, &["metadata", "name"]).is_some_and(np::placeholder_name) {
        return Some(np::PLACEHOLDER_REASON.into());
    }
    if fragment(Some(root), rel) {
        return Some(np::FRAGMENT_REASON.into());
    }
    if failed {
        return Some("the file does not parse as YAML".into());
    }
    None
}

/// The rows of one autoscaler, built before any of them is undecided.
struct Rows<'a> {
    format: &'static str,
    file: &'a str,
    unit: String,
    snapshot_id: &'a str,
    packets: Vec<ConfigPacket>,
}

impl Rows<'_> {
    fn push(&mut self, key: &str, value: Result<String, String>, provenance: Vec<ProvenanceStep>) {
        let resolution = if provenance.iter().all(|s| s.role == "platform-default") {
            Resolution::PlatformDefault
        } else {
            Resolution::AsAuthored
        };
        let value = value.unwrap_or_else(|why| format!("{}{why}", crate::UNDECIDED_PREFIX));
        self.packets.push(ConfigPacket {
            snapshot_id: self.snapshot_id.to_string(),
            format: self.format.to_string(),
            file_path: self.file.to_string(),
            line: 0,
            unit: self.unit.clone(),
            key: crate::key_ledger::declared(self.format, key),
            resolved_value: Some(value),
            resolution,
            provenance,
        });
    }

    fn step(&self, key_path: &str, authored: bool) -> ProvenanceStep {
        if authored {
            ProvenanceStep::new(self.file, key_path, "explicit")
        } else {
            ProvenanceStep::new("", key_path, "platform-default")
        }
    }

    /// Undecide every row with `why`, when there is one.
    fn finish(mut self, why: Option<String>, out: &mut Retrieved) {
        if let Some(why) = why {
            for p in &mut self.packets {
                np::undecide(p, &why);
            }
        }
        out.packets.extend(self.packets);
    }
}

/// The floor-of-one class of a minimum, or `None` when the minimum is one
/// and the exposure decides.
fn floor_class(min: i64) -> Option<&'static str> {
    match min {
        1 => None,
        m if m < 1 => Some("zero"),
        _ => Some("above-one"),
    }
}

/// The rows of one HorizontalPodAutoscaler.
fn hpa_rows(tree: &Tree, file: &YamlFile, doc: &Value, rows: &mut Rows) -> Option<String> {
    let rel = file.rel.as_str();
    let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
    let max = int_at(doc, &["spec", "maxReplicas"]);
    let min = int_at(doc, &["spec", "minReplicas"]).map(|m| m.unwrap_or(1));
    let min_authored = at(doc, &["spec", "minReplicas"]).is_some();
    let bounds = vec![
        rows.step("spec.minReplicas", min_authored),
        rows.step("spec.maxReplicas", true),
    ];
    let equal = match (min, max) {
        (Ok(min), Ok(Some(max))) => Ok((min == max).to_string()),
        _ => Err("a replica bound is not an integer".to_string()),
    };
    rows.push(BOUNDS_EQUAL_KEY, equal, bounds.clone());

    let window_path = "spec.behavior.scaleDown.stabilizationWindowSeconds";
    let window_at = [
        "spec",
        "behavior",
        "scaleDown",
        "stabilizationWindowSeconds",
    ];
    let window = match int_at(doc, &window_at) {
        Ok(Some(w)) => Ok(w.to_string()),
        Ok(None) => Ok(DEFAULT_WINDOW_SECONDS.to_string()),
        Err(()) => Err("the stabilization window is not an integer".to_string()),
    };
    let window_step = rows.step(window_path, at(doc, &window_at).is_some());
    rows.push(SCALE_DOWN_KEY, window, vec![window_step]);

    let target_kind = str_at(doc, &["spec", "scaleTargetRef", "kind"]);
    let target_name = str_at(doc, &["spec", "scaleTargetRef", "name"]);
    let workload = match (target_kind, target_name) {
        (Some(kind), Some(name)) => tree.workload(dir, kind, name),
        _ => Err("the autoscaler names no target".to_string()),
    };
    let target_step = ProvenanceStep::new(rel, "spec.scaleTargetRef", "reference");

    let resources = utilization_resources(doc);
    let unrequested = if resources.is_empty() {
        Ok("none".to_string())
    } else {
        workload.as_ref().map_err(Clone::clone).map(|w| {
            let missing: Vec<&str> = resources
                .iter()
                .copied()
                .filter(|r| !requested(w.doc, r))
                .collect();
            if missing.is_empty() {
                "none".to_string()
            } else {
                missing.join(",")
            }
        })
    };
    rows.push(
        UNREQUESTED_KEY,
        unrequested,
        vec![rows.step("spec.metrics", true), target_step.clone()],
    );

    let floor = match min {
        Err(()) => Err("the minimum is not an integer".to_string()),
        Ok(min) => match floor_class(min) {
            Some(class) => Ok(class.to_string()),
            None => workload
                .as_ref()
                .map_err(Clone::clone)
                .map(|w| tree.exposure(w).to_string()),
        },
    };
    let mut floor_steps = bounds;
    floor_steps.truncate(1);
    floor_steps.push(target_step);
    rows.push(FLOOR_OF_ONE_KEY, floor, floor_steps);

    max.ok().flatten().is_none().then(|| {
        // `maxReplicas` is required: a document without it is a patch
        // a base completes.
        if at(doc, &["spec", "maxReplicas"]).is_none() {
            np::FRAGMENT_REASON.to_string()
        } else {
            "a replica bound is not an integer".to_string()
        }
    })
}

/// The rows of one KEDA ScaledObject.
fn scaled_object_rows(doc: &Value, rows: &mut Rows) -> Option<String> {
    let min = int_at(doc, &["spec", "minReplicaCount"]);
    let max = int_at(doc, &["spec", "maxReplicaCount"]);
    let equal = match (min, max) {
        (Ok(min), Ok(max)) => {
            Ok((min.unwrap_or(KEDA_DEFAULT_MIN) == max.unwrap_or(KEDA_DEFAULT_MAX)).to_string())
        }
        _ => Err("a replica bound is not an integer".to_string()),
    };
    let steps = vec![
        rows.step("spec.minReplicaCount", min.is_ok_and(|m| m.is_some())),
        rows.step("spec.maxReplicaCount", max.is_ok_and(|m| m.is_some())),
    ];
    rows.push(BOUNDS_EQUAL_KEY, equal, steps);

    let cooldown = match int_at(doc, &["spec", "cooldownPeriod"]) {
        Ok(Some(c)) => Ok(c.to_string()),
        Ok(None) => Ok(DEFAULT_WINDOW_SECONDS.to_string()),
        Err(()) => Err("the cooldown period is not an integer".to_string()),
    };
    let step = rows.step(
        "spec.cooldownPeriod",
        at(doc, &["spec", "cooldownPeriod"]).is_some(),
    );
    rows.push(COOLDOWN_KEY, cooldown, vec![step]);

    let annotations = at(doc, &["metadata", "annotations"]).and_then(Value::as_mapping);
    KEDA_PAUSED_ANNOTATIONS
        .iter()
        .find(|a| annotations.is_some_and(|m| m.contains_key(**a)))
        .map(|a| format!("the ScaledObject is paused ({a})"))
}

/// Emit the Kubernetes autoscaling rows of the repository at `root` into
/// `out`. Reads every YAML file of the repository, whether or not the
/// family claimed it: a workload, a Service or a route can sit in a file
/// that also holds a custom resource.
pub(super) fn retrieve(root: &Path, snapshot_id: &str, out: &mut Retrieved) {
    if np::root_token(root).is_some() {
        return;
    }
    let tree = Tree::read(root);
    for file in &tree.files {
        let text = &file.text;
        if !text.contains("HorizontalPodAutoscaler") && !text.contains("ScaledObject") {
            continue;
        }
        if np::path_token(&file.rel).is_some() {
            continue;
        }
        let (docs, failed) = file.docs();
        for doc in docs {
            let kind = str_at(doc, &["kind"]);
            let api = str_at(doc, &["apiVersion"]).unwrap_or("");
            let Some(name) = str_at(doc, &["metadata", "name"]) else {
                continue;
            };
            let (prefix, hpa) = match kind {
                Some("HorizontalPodAutoscaler") if api.starts_with("autoscaling/") => ("hpa", true),
                Some("ScaledObject") if api.starts_with("keda.sh/") => ("scaledobject", false),
                _ => continue,
            };
            let mut rows = Rows {
                format: "kubernetes",
                file: &file.rel,
                unit: format!("{prefix}:{name}"),
                snapshot_id,
                packets: Vec::new(),
            };
            let own = if hpa {
                hpa_rows(&tree, file, doc, &mut rows)
            } else {
                scaled_object_rows(doc, &mut rows)
            };
            let why = object_abstain(root, &file.rel, doc, *failed).or(own);
            rows.finish(why, out);
        }
    }
}

// --- Terraform ---

/// The Terraform autoscalers: resource type, minimum and maximum attributes.
const TF_AUTOSCALERS: &[(&str, &str, &str)] = &[
    ("aws_autoscaling_group", "min_size", "max_size"),
    ("aws_appautoscaling_target", "min_capacity", "max_capacity"),
];

/// Resources whose reference to an autoscaler makes it scale.
const TF_POLICIES: &[&str] = &["aws_autoscaling_policy", "aws_appautoscaling_policy"];

/// Attributes of an `aws_autoscaling_group` that put it behind a load
/// balancer.
const TF_GROUP_BALANCER_ATTRS: &[&str] = &["target_group_arns", "load_balancers"];

/// A top-level item of an HCL body: an attribute and its expression text,
/// or a block with its labels and body text.
enum Hcl<'a> {
    Attr(&'a str, &'a str),
    Block(&'a str, Vec<&'a str>, &'a str),
}

/// The index just past the string opening at `i` (a `"`), interpolations
/// and their nested strings included.
fn string_end(b: &[u8], i: usize) -> usize {
    let mut i = i + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return i + 1,
            b'$' | b'%' if b.get(i + 1) == Some(&b'{') => i = group_end(b, i + 1),
            _ => i += 1,
        }
    }
    b.len()
}

/// The index just past the bracket that closes the one at `i`.
fn group_end(b: &[u8], i: usize) -> usize {
    let mut depth = 0usize;
    let mut i = i;
    while i < b.len() {
        match b[i] {
            b'"' => {
                i = string_end(b, i);
                continue;
            }
            b'#' => i = line_end(b, i),
            b'/' if b.get(i + 1) == Some(&b'/') => i = line_end(b, i),
            b'/' if b.get(i + 1) == Some(&b'*') => i = comment_end(b, i),
            b'<' if b.get(i + 1) == Some(&b'<') => {
                i = heredoc_end(b, i);
                continue;
            }
            b'{' | b'[' | b'(' => depth += 1,
            b'}' | b']' | b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    b.len()
}

/// The index of the newline that ends the line at `i` (or the end).
fn line_end(b: &[u8], i: usize) -> usize {
    b[i..]
        .iter()
        .position(|c| *c == b'\n')
        .map_or(b.len(), |p| i + p)
}

/// The index of the `/` that closes the block comment at `i`.
fn comment_end(b: &[u8], i: usize) -> usize {
    b[i + 2..]
        .windows(2)
        .position(|w| w == b"*/")
        .map_or(b.len(), |p| i + 2 + p + 1)
}

/// The index just past the heredoc opening at `i` (`<<EOF` or `<<-EOF`),
/// or past the `<<` when no identifier follows.
fn heredoc_end(b: &[u8], i: usize) -> usize {
    let mut j = i + 2;
    if b.get(j) == Some(&b'-') {
        j += 1;
    }
    let start = j;
    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
        j += 1;
    }
    if j == start {
        return i + 2;
    }
    let marker = &b[start..j];
    let mut line = line_end(b, j);
    while line < b.len() {
        let next = line_end(b, line + 1);
        if b[line + 1..next].trim_ascii() == marker {
            return next;
        }
        line = next;
    }
    b.len()
}

/// The top-level attributes and blocks of an HCL body. Anything the
/// reader does not recognize is skipped to the end of its line.
fn hcl_items(src: &str) -> Vec<Hcl<'_>> {
    let b = src.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            c if c.is_ascii_whitespace() => {
                i += 1;
                continue;
            }
            b'#' => {
                i = line_end(b, i);
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                i = line_end(b, i);
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i = comment_end(b, i) + 1;
                continue;
            }
            _ => {}
        }
        let start = i;
        while i < b.len() && ident(b[i]) {
            i += 1;
        }
        let name = &src[start..i];
        if name.is_empty() {
            i = line_end(b, i);
            continue;
        }
        while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
            i += 1;
        }
        if b.get(i) == Some(&b'=') && b.get(i + 1) != Some(&b'=') {
            // An expression ends at the first newline outside brackets.
            let value_start = i + 1;
            let mut j = value_start;
            while j < b.len() && b[j] != b'\n' {
                j = match b[j] {
                    b'"' => string_end(b, j),
                    b'{' | b'[' | b'(' => group_end(b, j),
                    b'<' if b.get(j + 1) == Some(&b'<') => heredoc_end(b, j),
                    b'#' => line_end(b, j),
                    b'/' if b.get(j + 1) == Some(&b'/') => line_end(b, j),
                    _ => j + 1,
                };
            }
            out.push(Hcl::Attr(name, src[value_start..j.min(b.len())].trim()));
            i = j;
            continue;
        }
        let mut labels = Vec::new();
        loop {
            while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
                i += 1;
            }
            match b.get(i) {
                Some(b'"') => {
                    let end = string_end(b, i);
                    labels.push(&src[i + 1..end.saturating_sub(1).max(i + 1)]);
                    i = end;
                }
                Some(&c) if ident(c) => {
                    let s = i;
                    while i < b.len() && ident(b[i]) {
                        i += 1;
                    }
                    labels.push(&src[s..i]);
                }
                _ => break,
            }
        }
        if b.get(i) == Some(&b'{') {
            let end = group_end(b, i);
            let body = &src[i + 1..end.saturating_sub(1).max(i + 1)];
            out.push(Hcl::Block(name, labels, body));
            i = end;
        } else {
            i = line_end(b, i);
        }
    }
    out
}

fn hcl_attr<'a>(items: &[Hcl<'a>], name: &str) -> Option<&'a str> {
    items.iter().find_map(|it| match it {
        Hcl::Attr(k, v) if *k == name => Some(*v),
        _ => None,
    })
}

fn hcl_has_block(items: &[Hcl], name: &str) -> bool {
    items
        .iter()
        .any(|it| matches!(it, Hcl::Block(k, _, _) if *k == name))
}

/// A literal whole number, bare or quoted.
fn hcl_int(v: &str) -> Option<i64> {
    let v = v.split('#').next().unwrap_or(v);
    let v = v.split("//").next().unwrap_or(v);
    v.trim().trim_matches('"').parse().ok()
}

/// Whether `text` references the resource address `addr` (`type.name`) as
/// a whole address.
fn references(text: &str, addr: &str) -> bool {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    text.match_indices(addr).any(|(i, _)| {
        let before = text[..i].chars().next_back();
        let after = text[i + addr.len()..].chars().next();
        !before.is_some_and(|c| ident(c) || c == '.') && !after.is_some_and(ident)
    })
}

/// One `resource` block of a Terraform directory.
struct TfResource<'a> {
    file: &'a str,
    ty: &'a str,
    name: &'a str,
    body: &'a str,
}

/// Emit the Terraform autoscaling rows of the claimed `files` into `out`.
/// Runs after the module kinds are emitted (`terraform.module-kind` in
/// `out`): only a root module's bounds are the deployed ones.
pub(crate) fn retrieve_terraform(
    files: &[(String, String)],
    snapshot_id: &str,
    out: &mut Retrieved,
) {
    let dir_of = |rel: &str| rel.rsplit_once('/').map_or("", |(d, _)| d).to_string();
    let mut dirs: BTreeMap<String, Vec<TfResource>> = BTreeMap::new();
    for (rel, text) in files.iter().filter(|(rel, _)| rel.ends_with(".tf")) {
        for item in hcl_items(text) {
            if let Hcl::Block("resource", labels, body) = item {
                if let [ty, name] = labels.as_slice() {
                    dirs.entry(dir_of(rel)).or_default().push(TfResource {
                        file: rel,
                        ty,
                        name,
                        body,
                    });
                }
            }
        }
    }
    let kinds: BTreeMap<String, String> = out
        .packets
        .iter()
        .filter(|p| p.format == "terraform" && p.key == "terraform.module-kind")
        .map(|p| {
            let kind = p.resolved_value.clone().unwrap_or_default();
            (dir_of(&p.file_path), kind)
        })
        .collect();
    for (dir, resources) in &dirs {
        for r in resources {
            let Some((_, min_attr, max_attr)) = TF_AUTOSCALERS.iter().find(|a| a.0 == r.ty) else {
                continue;
            };
            let addr = format!("{}.{}", r.ty, r.name);
            let policy = resources
                .iter()
                .find(|p| TF_POLICIES.contains(&p.ty) && references(p.body, &addr));
            let Some(policy) = policy else {
                continue;
            };
            let items = hcl_items(r.body);
            let min = hcl_attr(&items, min_attr).and_then(hcl_int);
            let max = hcl_attr(&items, max_attr).and_then(hcl_int);
            let mut rows = Rows {
                format: "terraform",
                file: r.file,
                unit: format!("resource:{addr}"),
                snapshot_id,
                packets: Vec::new(),
            };
            let bounds = vec![
                rows.step(&format!("{addr}.{min_attr}"), true),
                rows.step(&format!("{addr}.{max_attr}"), true),
                ProvenanceStep::new(
                    policy.file,
                    &format!("{}.{}", policy.ty, policy.name),
                    "reference",
                ),
            ];
            let equal = match (min, max) {
                (Some(min), Some(max)) => Ok((min == max).to_string()),
                _ => Err("a bound is not a literal number".to_string()),
            };
            rows.push(BOUNDS_EQUAL_KEY, equal, bounds.clone());
            let floor = match min {
                None => Err("the minimum is not a literal number".to_string()),
                Some(min) => Ok(floor_class(min)
                    .unwrap_or_else(|| {
                        if load_balanced(r, &items, resources) {
                            "load-balanced"
                        } else {
                            "no-load-balancer"
                        }
                    })
                    .to_string()),
            };
            rows.push(FLOOR_OF_ONE_KEY, floor, bounds);
            let root = kinds.get(dir).map(String::as_str) == Some("root")
                && !dir.split('/').any(|seg| seg == "modules");
            let why = path_abstain(r.file).or_else(|| {
                (!root).then(|| "not a root module: a caller sets the bounds".to_string())
            });
            rows.finish(why, out);
        }
    }
}

/// Whether the Terraform autoscaler `r` sits behind a load balancer: its
/// own attributes, an attachment, or the ECS service it scales.
fn load_balanced(r: &TfResource, items: &[Hcl], resources: &[TfResource]) -> bool {
    let addr = format!("{}.{}", r.ty, r.name);
    if r.ty == "aws_autoscaling_group" {
        return TF_GROUP_BALANCER_ATTRS
            .iter()
            .any(|a| hcl_attr(items, a).is_some())
            || resources
                .iter()
                .any(|a| a.ty == "aws_autoscaling_attachment" && references(a.body, &addr));
    }
    let resource_id = hcl_attr(items, "resource_id").unwrap_or("");
    resources.iter().any(|s| {
        s.ty == "aws_ecs_service"
            && references(resource_id, &format!("aws_ecs_service.{}", s.name))
            && hcl_has_block(&hcl_items(s.body), "load_balancer")
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ConfigRetriever;
    use rvl_core::Verdict::{self, Abstain, Satisfies, Violates};
    use rvl_spec::{ConfigExpect, ConfigKeySpec, SpecCache, SpecFile};

    /// The one expectation that decides each row.
    fn specs() -> SpecCache {
        let spec = |format: &str, key: &str, expect: ConfigExpect| ConfigKeySpec {
            format: format.into(),
            key: key.into(),
            expect,
            confidence: 0.9,
            rationale: String::new(),
            control: "RC-078".into(),
            severity: "medium".into(),
            fix: String::new(),
            gate: String::new(),
        };
        let not_equal = || ConfigExpect::Equals {
            value: "false".into(),
        };
        SpecCache::from_file(SpecFile {
            config_keys: vec![
                spec("kubernetes", BOUNDS_EQUAL_KEY, not_equal()),
                spec(
                    "kubernetes",
                    SCALE_DOWN_KEY,
                    ConfigExpect::AtLeast { value: 1.0 },
                ),
                spec(
                    "kubernetes",
                    COOLDOWN_KEY,
                    ConfigExpect::AtLeast { value: 6.0 },
                ),
                spec(
                    "kubernetes",
                    UNREQUESTED_KEY,
                    ConfigExpect::Equals {
                        value: "none".into(),
                    },
                ),
                spec(
                    "kubernetes",
                    FLOOR_OF_ONE_KEY,
                    ConfigExpect::OneOf {
                        values: vec!["unexposed".into(), "above-one".into(), "zero".into()],
                    },
                ),
                spec("terraform", BOUNDS_EQUAL_KEY, not_equal()),
                spec(
                    "terraform",
                    FLOOR_OF_ONE_KEY,
                    ConfigExpect::OneOf {
                        values: vec!["no-load-balancer".into(), "above-one".into(), "zero".into()],
                    },
                ),
            ],
            ..Default::default()
        })
    }

    /// Scan the repository `repo` made of `files` the way the walk does,
    /// with `retriever`. Returns `(unit, key, verdict, value)` rows of the
    /// autoscaling keys.
    fn scan(
        retriever: &dyn ConfigRetriever,
        repo: &str,
        files: &[(&str, &str)],
    ) -> Vec<(String, String, Verdict, String)> {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(repo);
        let mut claimed = Vec::new();
        for (rel, contents) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
            if retriever.matches(rel) || retriever.matches_head(rel, contents) {
                claimed.push((rel.to_string(), contents.to_string()));
            }
        }
        claimed.sort();
        let got = retriever.retrieve_all(&root, &claimed, "snap");
        let specs = specs();
        let keys = [
            BOUNDS_EQUAL_KEY,
            FLOOR_OF_ONE_KEY,
            SCALE_DOWN_KEY,
            UNREQUESTED_KEY,
            COOLDOWN_KEY,
        ];
        got.packets
            .iter()
            .filter(|p| keys.contains(&p.key.as_str()))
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

    fn k8s(files: &[(&str, &str)]) -> Vec<(String, String, Verdict, String)> {
        scan(&super::super::Kubernetes, "platform", files)
    }

    /// The verdict and value of `key` of `unit`.
    fn row(rows: &[(String, String, Verdict, String)], unit: &str, key: &str) -> (Verdict, String) {
        let hit: Vec<_> = rows.iter().filter(|r| r.0 == unit && r.1 == key).collect();
        assert_eq!(hit.len(), 1, "{unit} {key}: {rows:#?}");
        (hit[0].2, hit[0].3.clone())
    }

    fn verdict(rows: &[(String, String, Verdict, String)], unit: &str, key: &str) -> Verdict {
        row(rows, unit, key).0
    }

    /// A Deployment `api` labelled `app: api`, with `resources` under its
    /// one container.
    fn deploy(resources: &str) -> String {
        format!(
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  selector:\n    matchLabels:\n      app: api\n  template:\n    metadata:\n      labels:\n        app: api\n    spec:\n      containers:\n        - name: app\n          image: ghcr.io/acme/api:v1\n{resources}"
        )
    }

    const REQUESTS: &str = "          resources:\n            requests:\n              cpu: 100m\n              memory: 128Mi\n";

    /// An `autoscaling/v2` HPA of the Deployment `api` with `spec` lines.
    fn hpa(spec: &str) -> String {
        format!(
            "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\nmetadata:\n  name: api\nspec:\n  scaleTargetRef:\n    apiVersion: apps/v1\n    kind: Deployment\n    name: api\n{spec}"
        )
    }

    const SERVICE: &str = "apiVersion: v1\nkind: Service\nmetadata:\n  name: api\nspec:\n  selector:\n    app: api\n  ports:\n    - port: 80\n";

    const INGRESS: &str = "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: api\nspec:\n  rules:\n    - host: api.acme.io\n      http:\n        paths:\n          - path: /\n            pathType: Prefix\n            backend:\n              service:\n                name: api\n                port:\n                  number: 80\n";

    const PDB: &str = "apiVersion: policy/v1\nkind: PodDisruptionBudget\nmetadata:\n  name: api\nspec:\n  maxUnavailable: 1\n  selector:\n    matchLabels:\n      app: api\n";

    #[test]
    fn equal_hpa_bounds_violate_and_a_range_satisfies() {
        let d = deploy(REQUESTS);
        let pinned = hpa("  minReplicas: 3\n  maxReplicas: 3\n");
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &pinned)]);
        assert_eq!(
            row(&rows, "hpa:api", BOUNDS_EQUAL_KEY),
            (Violates, "true".into())
        );
        let range = hpa("  minReplicas: 3\n  maxReplicas: 6\n");
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &range)]);
        assert_eq!(
            row(&rows, "hpa:api", BOUNDS_EQUAL_KEY),
            (Satisfies, "false".into())
        );
    }

    const SCALED_OBJECT: &str = "apiVersion: keda.sh/v1alpha1\nkind: ScaledObject\nmetadata:\n  name: worker\nspec:\n  scaleTargetRef:\n    name: worker\n";

    #[test]
    fn equal_scaled_object_bounds_violate_and_the_defaults_satisfy() {
        let pinned = format!("{SCALED_OBJECT}  minReplicaCount: 2\n  maxReplicaCount: 2\n");
        let rows = k8s(&[("k8s/worker.yaml", &pinned)]);
        assert_eq!(
            verdict(&rows, "scaledobject:worker", BOUNDS_EQUAL_KEY),
            Violates
        );
        let rows = k8s(&[("k8s/worker.yaml", SCALED_OBJECT)]);
        assert_eq!(
            verdict(&rows, "scaledobject:worker", BOUNDS_EQUAL_KEY),
            Satisfies
        );
    }

    #[test]
    fn a_zero_scale_down_window_violates_and_the_default_satisfies() {
        let d = deploy(REQUESTS);
        let zero = hpa("  minReplicas: 2\n  maxReplicas: 6\n  behavior:\n    scaleDown:\n      stabilizationWindowSeconds: 0\n");
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &zero)]);
        assert_eq!(
            row(&rows, "hpa:api", SCALE_DOWN_KEY),
            (Violates, "0".into())
        );
        let default = hpa("  minReplicas: 2\n  maxReplicas: 6\n");
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &default)]);
        assert_eq!(
            row(&rows, "hpa:api", SCALE_DOWN_KEY),
            (Satisfies, "300".into())
        );
    }

    #[test]
    fn a_short_cooldown_violates_and_a_minute_satisfies() {
        let short = format!("{SCALED_OBJECT}  cooldownPeriod: 5\n");
        let rows = k8s(&[("k8s/worker.yaml", &short)]);
        assert_eq!(
            verdict(&rows, "scaledobject:worker", COOLDOWN_KEY),
            Violates
        );
        let minute = format!("{SCALED_OBJECT}  cooldownPeriod: 60\n");
        let rows = k8s(&[("k8s/worker.yaml", &minute)]);
        assert_eq!(
            verdict(&rows, "scaledobject:worker", COOLDOWN_KEY),
            Satisfies
        );
    }

    #[test]
    fn a_paused_scaled_object_abstains() {
        let paused = format!("{SCALED_OBJECT}  cooldownPeriod: 0\n").replace(
            "  name: worker\nspec",
            "  name: worker\n  annotations:\n    autoscaling.keda.sh/paused: \"true\"\nspec",
        );
        let rows = k8s(&[("k8s/worker.yaml", &paused)]);
        assert_eq!(verdict(&rows, "scaledobject:worker", COOLDOWN_KEY), Abstain);
    }

    const CPU_TARGET: &str = "  minReplicas: 2\n  maxReplicas: 6\n  metrics:\n    - type: Resource\n      resource:\n        name: cpu\n        target:\n          type: Utilization\n          averageUtilization: 70\n";

    #[test]
    fn a_utilization_target_without_a_request_violates_and_a_limit_satisfies() {
        let h = hpa(CPU_TARGET);
        let bare = deploy("");
        let rows = k8s(&[("k8s/api.yaml", &bare), ("k8s/hpa.yaml", &h)]);
        assert_eq!(
            row(&rows, "hpa:api", UNREQUESTED_KEY),
            (Violates, "cpu".into())
        );
        let limited =
            deploy("          resources:\n            limits:\n              cpu: 500m\n");
        let rows = k8s(&[("k8s/api.yaml", &limited), ("k8s/hpa.yaml", &h)]);
        assert_eq!(
            row(&rows, "hpa:api", UNREQUESTED_KEY),
            (Satisfies, "none".into())
        );
        // An autoscaling/v1 HPA always targets CPU utilization.
        let v1 = "apiVersion: autoscaling/v1\nkind: HorizontalPodAutoscaler\nmetadata:\n  name: api\nspec:\n  scaleTargetRef:\n    kind: Deployment\n    name: api\n  minReplicas: 2\n  maxReplicas: 4\n";
        let rows = k8s(&[("k8s/api.yaml", &bare), ("k8s/hpa.yaml", v1)]);
        assert_eq!(verdict(&rows, "hpa:api", UNREQUESTED_KEY), Violates);
    }

    #[test]
    fn a_workload_absent_doubled_or_patched_abstains() {
        let h = hpa(CPU_TARGET);
        let bare = deploy("");
        let rows = k8s(&[("k8s/hpa.yaml", &h)]);
        assert_eq!(verdict(&rows, "hpa:api", UNREQUESTED_KEY), Abstain);
        let rows = k8s(&[
            ("k8s/hpa.yaml", &h),
            ("k8s/a/api.yaml", &bare),
            ("k8s/b/api.yaml", &bare),
        ]);
        assert_eq!(verdict(&rows, "hpa:api", UNREQUESTED_KEY), Abstain);
        let patch =
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api\nspec:\n  replicas: 2\n";
        let rows = k8s(&[
            ("k8s/hpa.yaml", &h),
            ("k8s/api.yaml", &bare),
            ("k8s/patches/api.yaml", patch),
        ]);
        assert_eq!(verdict(&rows, "hpa:api", UNREQUESTED_KEY), Abstain);
        // The parent directory's tree is read when the autoscaler's own
        // does not hold the workload.
        let rows = k8s(&[("k8s/api.yaml", &bare), ("k8s/scaling/hpa.yaml", &h)]);
        assert_eq!(verdict(&rows, "hpa:api", UNREQUESTED_KEY), Violates);
    }

    #[test]
    fn a_floor_of_one_on_a_routed_workload_violates_and_an_unrouted_twin_satisfies() {
        let d = deploy(REQUESTS);
        let h = hpa("  maxReplicas: 4\n");
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &h),
            ("k8s/svc.yaml", SERVICE),
            ("k8s/ingress.yaml", INGRESS),
        ]);
        assert_eq!(
            row(&rows, "hpa:api", FLOOR_OF_ONE_KEY),
            (Violates, "routed".into())
        );
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &h),
            ("k8s/svc.yaml", SERVICE),
        ]);
        assert_eq!(
            row(&rows, "hpa:api", FLOOR_OF_ONE_KEY),
            (Satisfies, "unexposed".into())
        );
        // A LoadBalancer Service reaches the workload without a route.
        let lb = SERVICE.replace("spec:\n", "spec:\n  type: LoadBalancer\n");
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &h),
            ("k8s/svc.yaml", &lb),
        ]);
        assert_eq!(verdict(&rows, "hpa:api", FLOOR_OF_ONE_KEY), Violates);
        // Two copies at the floor satisfy whatever routes to them.
        let two = hpa("  minReplicas: 2\n  maxReplicas: 4\n");
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &two),
            ("k8s/svc.yaml", SERVICE),
            ("k8s/ingress.yaml", INGRESS),
        ]);
        assert_eq!(
            row(&rows, "hpa:api", FLOOR_OF_ONE_KEY),
            (Satisfies, "above-one".into())
        );
    }

    #[test]
    fn a_mesh_route_to_the_service_domain_name_routes() {
        let d = deploy(REQUESTS);
        let h = hpa("  maxReplicas: 4\n");
        let vs = "apiVersion: networking.istio.io/v1beta1\nkind: VirtualService\nmetadata:\n  name: api\nspec:\n  hosts: [api.acme.io]\n  http:\n    - route:\n        - destination:\n            host: api.prod.svc\n";
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &h),
            ("k8s/svc.yaml", SERVICE),
            ("k8s/vs.yaml", vs),
        ]);
        assert_eq!(
            row(&rows, "hpa:api", FLOOR_OF_ONE_KEY),
            (Violates, "routed".into())
        );
    }

    #[test]
    fn a_floor_of_one_under_a_disruption_budget_violates_and_an_unselected_twin_satisfies() {
        let d = deploy(REQUESTS);
        let h = hpa("  minReplicas: 1\n  maxReplicas: 4\n");
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &h),
            ("k8s/pdb.yaml", PDB),
        ]);
        assert_eq!(
            row(&rows, "hpa:api", FLOOR_OF_ONE_KEY),
            (Violates, "budgeted".into())
        );
        let other = PDB.replace("app: api", "app: web");
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/hpa.yaml", &h),
            ("k8s/pdb.yaml", &other),
        ]);
        assert_eq!(verdict(&rows, "hpa:api", FLOOR_OF_ONE_KEY), Satisfies);
    }

    #[test]
    fn an_hpa_without_a_maximum_is_a_patch_and_abstains() {
        let d = deploy("");
        let fragment = hpa("  minReplicas: 1\n");
        let rows = k8s(&[
            ("k8s/api.yaml", &d),
            ("k8s/overlays/prod/hpa-targets.yaml", &fragment),
            ("k8s/svc.yaml", SERVICE),
            ("k8s/ingress.yaml", INGRESS),
        ]);
        let keys = [
            BOUNDS_EQUAL_KEY,
            FLOOR_OF_ONE_KEY,
            SCALE_DOWN_KEY,
            UNREQUESTED_KEY,
        ];
        for key in keys {
            assert_eq!(verdict(&rows, "hpa:api", key), Abstain, "{key}");
        }
    }

    #[test]
    fn a_templated_bound_abstains() {
        let d = deploy(REQUESTS);
        let h = hpa("  minReplicas: ${MIN_REPLICAS}\n  maxReplicas: ${MIN_REPLICAS}\n");
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &h)]);
        assert_eq!(verdict(&rows, "hpa:api", BOUNDS_EQUAL_KEY), Abstain);
        assert_eq!(verdict(&rows, "hpa:api", FLOOR_OF_ONE_KEY), Abstain);
    }

    #[test]
    fn a_non_production_autoscaler_abstains_or_emits_nothing() {
        let d = deploy(REQUESTS);
        let pinned = hpa("  minReplicas: 2\n  maxReplicas: 2\n");
        for rel in [
            "legacy/hpa.yaml",
            "k8s/bench/hpa.yaml",
            "third_party/app/hpa.yaml",
        ] {
            let rows = k8s(&[("k8s/api.yaml", &d), (rel, &pinned)]);
            assert_eq!(
                verdict(&rows, "hpa:api", BOUNDS_EQUAL_KEY),
                Abstain,
                "{rel}"
            );
        }
        let staged = pinned.replace("  name: api\nspec", "  name: api\n  namespace: chaos\nspec");
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &staged)]);
        assert_eq!(verdict(&rows, "hpa:api", BOUNDS_EQUAL_KEY), Abstain);
        // The shared classifier's paths and sample repositories emit nothing.
        let rows = k8s(&[("k8s/api.yaml", &d), ("examples/hpa.yaml", &pinned)]);
        assert!(rows.is_empty(), "{rows:?}");
        let rows = scan(
            &super::super::Kubernetes,
            "samples",
            &[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &pinned)],
        );
        assert!(rows.is_empty(), "{rows:?}");
        // The twin in a production path is judged.
        let rows = k8s(&[("k8s/api.yaml", &d), ("k8s/hpa.yaml", &pinned)]);
        assert_eq!(verdict(&rows, "hpa:api", BOUNDS_EQUAL_KEY), Violates);
    }

    // ---- Terraform ----

    const PROVIDER: &str = "provider \"aws\" {\n  region = \"eu-west-1\"\n}\n";

    fn group(bounds: &str, extra: &str) -> String {
        format!(
            "resource \"aws_autoscaling_group\" \"web\" {{\n  name = \"web-${{var.env}}\"\n{bounds}{extra}  launch_template {{\n    id = aws_launch_template.web.id\n  }}\n  user_data = <<-EOF\n    #!/bin/sh\n    echo {{\n  EOF\n}}\n"
        )
    }

    const GROUP_POLICY: &str = "resource \"aws_autoscaling_policy\" \"cpu\" {\n  name                   = \"cpu\"\n  autoscaling_group_name = aws_autoscaling_group.web.name\n  policy_type            = \"TargetTrackingScaling\"\n}\n";

    fn tf(repo: &str, files: &[(&str, &str)]) -> Vec<(String, String, Verdict, String)> {
        scan(&crate::terraform::Terraform, repo, files)
    }

    const GROUP: &str = "resource:aws_autoscaling_group.web";

    #[test]
    fn equal_terraform_bounds_violate_and_a_range_satisfies() {
        let pinned = group("  min_size = 2\n  max_size = 2\n", "");
        let rows = tf(
            "infra",
            &[("prod/main.tf", &format!("{PROVIDER}{pinned}{GROUP_POLICY}"))],
        );
        assert_eq!(
            row(&rows, GROUP, BOUNDS_EQUAL_KEY),
            (Violates, "true".into())
        );
        let range = group("  min_size = 2\n  max_size = 6\n", "");
        let rows = tf(
            "infra",
            &[("prod/main.tf", &format!("{PROVIDER}{range}{GROUP_POLICY}"))],
        );
        assert_eq!(
            row(&rows, GROUP, BOUNDS_EQUAL_KEY),
            (Satisfies, "false".into())
        );
    }

    #[test]
    fn a_load_balanced_group_at_one_violates_and_an_unbalanced_twin_satisfies() {
        let lb = group(
            "  min_size = 1\n  max_size = 4\n",
            "  target_group_arns = [aws_lb_target_group.web.arn]\n",
        );
        let rows = tf(
            "infra",
            &[("prod/main.tf", &format!("{PROVIDER}{lb}{GROUP_POLICY}"))],
        );
        assert_eq!(
            row(&rows, GROUP, FLOOR_OF_ONE_KEY),
            (Violates, "load-balanced".into())
        );
        let plain = group("  min_size = 1\n  max_size = 4\n", "");
        let rows = tf(
            "infra",
            &[("prod/main.tf", &format!("{PROVIDER}{plain}{GROUP_POLICY}"))],
        );
        assert_eq!(
            row(&rows, GROUP, FLOOR_OF_ONE_KEY),
            (Satisfies, "no-load-balancer".into())
        );
        // An attachment in the same directory balances the group too.
        let attach = "resource \"aws_autoscaling_attachment\" \"web\" {\n  autoscaling_group_name = aws_autoscaling_group.web.id\n  lb_target_group_arn    = aws_lb_target_group.web.arn\n}\n";
        let rows = tf(
            "infra",
            &[
                ("prod/main.tf", &format!("{PROVIDER}{plain}{GROUP_POLICY}")),
                ("prod/lb.tf", attach),
            ],
        );
        assert_eq!(verdict(&rows, GROUP, FLOOR_OF_ONE_KEY), Violates);
    }

    #[test]
    fn an_ecs_target_at_one_behind_a_load_balancer_violates() {
        let service = |lb: &str| {
            format!("resource \"aws_ecs_service\" \"api\" {{\n  name = \"api\"\n{lb}}}\n")
        };
        let target = "resource \"aws_appautoscaling_target\" \"api\" {\n  min_capacity       = 1\n  max_capacity       = 4\n  resource_id        = \"service/${aws_ecs_cluster.main.name}/${aws_ecs_service.api.name}\"\n  scalable_dimension = \"ecs:service:DesiredCount\"\n}\nresource \"aws_appautoscaling_policy\" \"cpu\" {\n  resource_id = aws_appautoscaling_target.api.resource_id\n}\n";
        let unit = "resource:aws_appautoscaling_target.api";
        let balanced = service("  load_balancer {\n    container_name = \"api\"\n  }\n");
        let rows = tf(
            "infra",
            &[("ecs/main.tf", &format!("{PROVIDER}{balanced}{target}"))],
        );
        assert_eq!(verdict(&rows, unit, FLOOR_OF_ONE_KEY), Violates);
        let bare = service("");
        let rows = tf(
            "infra",
            &[("ecs/main.tf", &format!("{PROVIDER}{bare}{target}"))],
        );
        assert_eq!(verdict(&rows, unit, FLOOR_OF_ONE_KEY), Satisfies);
    }

    #[test]
    fn a_group_without_a_policy_emits_nothing_and_a_reusable_module_abstains() {
        let pinned = group("  min_size = 2\n  max_size = 2\n", "");
        let rows = tf("infra", &[("prod/main.tf", &format!("{PROVIDER}{pinned}"))]);
        assert!(rows.is_empty(), "{rows:?}");
        // No provider or backend: not a root module.
        let rows = tf(
            "infra",
            &[("asg/main.tf", &format!("{pinned}{GROUP_POLICY}"))],
        );
        assert_eq!(verdict(&rows, GROUP, BOUNDS_EQUAL_KEY), Abstain);
        let rows = tf(
            "infra",
            &[(
                "modules/asg/main.tf",
                &format!("{PROVIDER}{pinned}{GROUP_POLICY}"),
            )],
        );
        assert_eq!(verdict(&rows, GROUP, BOUNDS_EQUAL_KEY), Abstain);
        // A bound from a variable is not a literal.
        let var = group("  min_size = var.min\n  max_size = var.min\n", "");
        let rows = tf(
            "infra",
            &[("prod/main.tf", &format!("{PROVIDER}{var}{GROUP_POLICY}"))],
        );
        assert_eq!(verdict(&rows, GROUP, BOUNDS_EQUAL_KEY), Abstain);
        let rows = tf(
            "infra",
            &[(
                "legacy/main.tf",
                &format!("{PROVIDER}{pinned}{GROUP_POLICY}"),
            )],
        );
        assert_eq!(verdict(&rows, GROUP, BOUNDS_EQUAL_KEY), Abstain);
    }

    #[test]
    fn the_hcl_reader_skips_strings_heredocs_and_comments() {
        let src = "# a { comment\nresource \"a\" \"b\" {\n  x = \"}\" # }\n  y = <<EOF\n}\nEOF\n  z = 3\n  nested {\n    w = 1\n  }\n}\nlocals {\n  q = { a = 1 }\n}\n";
        let items = hcl_items(src);
        assert_eq!(items.len(), 2);
        let Hcl::Block(kind, labels, body) = &items[0] else {
            panic!("not a block");
        };
        assert_eq!((*kind, labels.as_slice()), ("resource", &["a", "b"][..]));
        let inner = hcl_items(body);
        assert_eq!(hcl_attr(&inner, "z").and_then(hcl_int), Some(3));
        assert!(hcl_has_block(&inner, "nested"));
        assert!(hcl_attr(&inner, "w").is_none());
        assert!(references(
            "x = aws_autoscaling_group.web.name",
            "aws_autoscaling_group.web"
        ));
        assert!(!references(
            "x = aws_autoscaling_group.web2.name",
            "aws_autoscaling_group.web"
        ));
    }
}
