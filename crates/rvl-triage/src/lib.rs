//! Triage: collapse per-site findings into the items a developer would read.

use rvl_core::{Site, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The class key: finding SHAPE, not location. Actionability is a property of
/// the shape, so judgment is paid per shape and stays consistent across sites.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct ClassKey {
    pub client_type: String,
    /// The site's framework type, empty when it has none. Carried so a reader
    /// of the class can find the spec the way the engine did
    /// (`SpecCache::api_for`). A client type has one framework type, so this
    /// never splits a class.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub framework_type: String,
    pub method: String,
    pub reason: String,
    pub scope: String,
}

/// The spec-class key for a site: "<type>.<method>". Minted here so every
/// producer of a findings row (the scan engine, the eval harness) writes the
/// same string, and a future per-class gate has one place to parse it back.
pub fn class_key_string(site: &Site) -> String {
    let (t, m) = site.api_key();
    format!("{t}.{m}")
}

pub fn class_of(site: &Site, reason: &str) -> ClassKey {
    ClassKey {
        client_type: if site.client_type.is_empty() {
            "?".into()
        } else {
            site.client_type.clone()
        },
        framework_type: site.framework_type.clone(),
        method: site.method.clone(),
        // The class reason is the RULE NAME that fired: the leading `;` clause,
        // stripped of any `:` tail. Both tails carry site-specific detail
        // ("only phase bounds: connect_timeout=5s; ...") that must not fragment
        // the class. What remains is a fixed phrase from the propagation
        // layer's vocabulary, so it is stored and displayed WHOLE -- a length
        // cap here once cut "no bound anywhere and the search was complete"
        // to "...the search was com" in every ladder row.
        reason: reason
            .split(';')
            .next()
            .unwrap_or(reason)
            .split(':')
            .next()
            .unwrap_or(reason)
            .trim()
            .to_string(),
        scope: site.scope().as_str().into(),
    }
}

/// Same lifecycle as a spec.
///
/// Deserialized through [`ClassJudgment::deserialize`] (the derive, kept
/// inherent by `remote = "Self"`) and then checked: a `shadow_severity`
/// outside [`SHADOW_SEVERITIES`] fails the load and names the api.
#[derive(Debug, Clone, Deserialize)]
#[serde(remote = "Self")]
pub struct ClassJudgment {
    pub api: String,
    pub scope: String,
    #[serde(default)]
    pub verdict: String, // surface | rollup | low_value | depends
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub fix: String,
    /// Control reference (e.g. "RC-043"), empty if the judgment names none.
    /// This is how a finding is born control-mapped: the judgment layer owns
    /// the mapping and triage only carries it through.
    #[serde(default)]
    pub control: String,
    /// The severity the class would have if its grade were turned on: one of
    /// [`SHADOW_SEVERITIES`], or empty. Display only: the gate reads
    /// `severity`, never this.
    #[serde(default)]
    pub shadow_severity: String,
    #[serde(flatten)]
    pub provenance: Provenance,
}

/// The values a judgment's `shadow_severity` may take, besides empty.
pub const SHADOW_SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

impl<'de> Deserialize<'de> for ClassJudgment {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let j = ClassJudgment::deserialize(d)?;
        if !j.shadow_severity.is_empty() && !SHADOW_SEVERITIES.contains(&j.shadow_severity.as_str())
        {
            return Err(serde::de::Error::custom(format!(
                "judgment {}: shadow_severity {:?} is not one of {}",
                j.api,
                j.shadow_severity,
                SHADOW_SEVERITIES.join(", ")
            )));
        }
        Ok(j)
    }
}

/// Display only: it never decides severity, elevation, gating or exit. Every
/// field is optional on the wire, so a judgment published without it, or
/// before it existed, reads as empty.
///
/// The refs are public corpus identities (pattern UUIDs, incident short
/// names) and are carried as given, never resolved.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// `pattern` | `incident` | `documentation` | `computed`, as the
    /// judgment gives it. `computed` is shown beside the severity.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_refs: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_note: String,
}

impl Provenance {
    pub fn is_empty(&self) -> bool {
        self.source_kind.is_empty() && self.source_refs.is_empty() && self.source_note.is_empty()
    }
}

#[derive(Debug, Serialize)]
pub struct TriagedItem {
    pub class: ClassKey,
    pub disposition: String,
    pub severity: String,
    /// Carried from the class judgment the way `severity` is; empty when
    /// it has none. Never gating.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub shadow_severity: String,
    pub fix: String,
    /// Control reference carried from the class judgment (e.g. "RC-043"),
    /// or the lane's own for an unjudged class: see [`triage_checking`].
    pub control: String,
    /// Provenance carried from the class judgment, the way `control` is.
    pub provenance: Provenance,
    pub site_count: usize,
    pub example_sites: Vec<String>,
    /// Every site of the class, `file:line`: what a path waiver is judged
    /// against, one site at a time. `example_sites` is its head.
    #[serde(skip)]
    pub sites: Vec<String>,
    /// Shown, never blocking: a construction rule gated on what a change
    /// introduces, at a site the change did not add.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub gate_exempt: bool,
}

/// A judgment's `api` with the form the corpus authors it in normalised away:
/// surrounding whitespace and a trailing `()` (`pgx.Tx.Exec()`).
fn normalize_judgment_api(api: &str) -> &str {
    let a = api.trim();
    a.strip_suffix("()").unwrap_or(a).trim_end()
}

/// The judgment that grades class `k`, or None when no judgment names it.
/// Most specific wins, never file order. A wrong match does not
/// just suppress: it also stamps the class with another judgment's severity,
/// fix text and RC control code.
pub fn judgment_for<'a>(k: &ClassKey, judgments: &'a [ClassJudgment]) -> Option<&'a ClassJudgment> {
    judgments
        .iter()
        .filter_map(|j| judgment_match_rank(j, k).map(|rank| (rank, j.api.len(), j)))
        .max_by_key(|(rank, len, _)| (*rank, *len))
        .map(|(_, _, j)| j)
}

/// The control of the class a site belongs to: the control a deterministic
/// row for the same site would carry. Empty when no judgment names the class,
/// or the judgment names no control.
pub fn control_for(site: &Site, reason: &str, judgments: &[ClassJudgment]) -> String {
    judgment_for(&class_of(site, reason), judgments)
        .map(|j| j.control.clone())
        .unwrap_or_default()
}

/// The client-type half of `api` given the method it must end with, or None if
/// it does not end with that method at a dot boundary.
///
/// Peels the METHOD off the end rather than splitting at the last dot, because
/// a method can itself contain one: the content lane authors
/// `secret.<rule_id>`, and a rule id like `gcp.api_key` would make a last-dot
/// split read the client type as `secret.gcp`. Anchoring on the method the
/// class actually has keeps both halves exact.
fn judgment_client_type<'a>(api: &'a str, method: &str) -> Option<&'a str> {
    normalize_judgment_api(api)
        .strip_suffix(method)?
        .strip_suffix('.')
        .filter(|t| !t.is_empty())
}

/// How specifically `j` matches class `k`: higher is more specific, None is no
/// match. EXACT comparison throughout.
///
/// Three more holes came from the same shape: an unresolved client type
/// (`"?"`) skipped the type guard entirely and so absorbed any judgment in
/// scope, an empty method made `contains("")` universally true, and `find`
/// returned file order rather than the best match.
fn judgment_match_rank(j: &ClassJudgment, k: &ClassKey) -> Option<u8> {
    if j.scope != k.scope {
        return None;
    }
    if k.method.is_empty() {
        return None;
    }
    let jt = judgment_client_type(&j.api, &k.method)?;
    if jt == k.client_type {
        return Some(2);
    }
    // Judgments may name only the last PATH segment of a qualified type
    // (`v9.Client` for `github.com/redis/go-redis/v9.Client`), which is the
    // flexibility the substring match was really there for. Compared WHOLE, so
    // a bare `Client` no longer matches every package's client.
    //
    // An unresolved client type is `"?"`, which contains no `/` and so only
    // ever matches a judgment that literally writes `?`. That is deliberate:
    // a class whose type could not be resolved must fall through to `unjudged`
    // and be surfaced, not silently inherit an unrelated judgment.
    if k.client_type.rsplit('/').next() == Some(jt) {
        return Some(1);
    }
    None
}

/// Group violating findings into classes and apply judgments. Classes without a
/// judgment surface as `unjudged` rather than being dropped: silent suppression
/// of an unjudged class is how a real problem disappears without anyone
/// deciding it should.
pub fn triage(
    sites: &[Site],
    verdicts: &[(String, Verdict, String)], // (site_id, verdict, reason)
    judgments: &[ClassJudgment],
) -> Vec<TriagedItem> {
    // Keyed on site_key (file:line:client_type:method), NOT id() (file:line):
    // chained calls share a line, so id() collides and a violate on `.execute`
    // would be rematched to the `.select` site and mislabeled.
    // The `verdicts` ids MUST therefore be site_keys, supplied by the caller.
    let by_key: BTreeMap<&str, &Site> = sites
        .iter()
        .map(|s| (Box::leak(s.site_key().into_boxed_str()) as &str, s))
        .collect();
    let mut classes: BTreeMap<ClassKey, Vec<String>> = BTreeMap::new();
    for (key, v, reason) in verdicts {
        if *v != Verdict::Violates {
            continue;
        }
        if let Some(s) = by_key.get(key.as_str()) {
            // Store the readable `file:line` for example_sites; grouping is by
            // the class derived from the correctly-matched site.
            classes.entry(class_of(s, reason)).or_default().push(s.id());
        }
    }

    let mut out: Vec<TriagedItem> = classes
        .into_iter()
        .map(|(k, ids)| {
            let j = judgment_for(&k, judgments);
            TriagedItem {
                disposition: j
                    .map(|j| j.verdict.clone())
                    .unwrap_or_else(|| "unjudged".into()),
                severity: j.map(|j| j.severity.clone()).unwrap_or_default(),
                shadow_severity: j.map(|j| j.shadow_severity.clone()).unwrap_or_default(),
                fix: j.map(|j| j.fix.clone()).unwrap_or_default(),
                control: j.map(|j| j.control.clone()).unwrap_or_default(),
                provenance: j.map(|j| j.provenance.clone()).unwrap_or_default(),
                site_count: ids.len(),
                example_sites: ids.iter().take(3).cloned().collect(),
                sites: ids,
                class: k,
                gate_exempt: false,
            }
        })
        .filter(|t| t.disposition != "low_value")
        .collect();
    out.sort_by_key(|t| std::cmp::Reverse(t.site_count));
    out
}

/// [`triage`] for a lane whose every violation checks one control: an
/// unjudged class names `control` rather than none, so it can still be counted
/// and tied to causal factors. A judged class keeps its judgment's control.
/// Disposition and severity are untouched: unjudged stays advisory.
pub fn triage_checking(
    sites: &[Site],
    verdicts: &[(String, Verdict, String)],
    judgments: &[ClassJudgment],
    control: &str,
) -> Vec<TriagedItem> {
    let mut items = triage(sites, verdicts, judgments);
    for t in items.iter_mut().filter(|t| t.disposition == "unjudged") {
        t.control = control.to_string();
    }
    items
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(path: &str, line: u32, ct: &str, m: &str) -> Site {
        Site {
            file_path: path.into(),
            line_number: line,
            client_type: ct.into(),
            method: m.into(),
            ..Default::default()
        }
    }

    #[test]
    fn instances_of_one_shape_collapse_to_one_item() {
        let sites: Vec<Site> = (1..=50)
            .map(|i| site("a/f.go", i, "db.Pool", "Query"))
            .collect();
        let verdicts: Vec<_> = sites
            .iter()
            .map(|s| {
                (
                    s.site_key(),
                    Verdict::Violates,
                    "no bound anywhere".to_string(),
                )
            })
            .collect();
        let items = triage(&sites, &verdicts, &[]);
        assert_eq!(items.len(), 1, "50 instances of one shape are one item");
        assert_eq!(items[0].site_count, 50);
    }

    #[test]
    fn chained_line_labels_the_violating_call_not_a_sibling() {
        // Regression: `db.selectFrom(...).select(...).execute()`
        // puts a not_applicable `.select` and a violating `.execute` on ONE
        // line. Keyed on file:line the violate would be mislabeled `.select`;
        // keyed on site_key it is correctly the `.execute`.
        let sel = site("a/repo.ts", 10, "kysely.SelectQueryBuilder", "select");
        let exec = site("a/repo.ts", 10, "kysely.SelectQueryBuilder", "execute");
        let sites = vec![sel.clone(), exec.clone()];
        // Only the .execute is a violate; the .select is not_applicable.
        let verdicts = vec![
            (
                sel.site_key(),
                Verdict::NotApplicable,
                "does not block".into(),
            ),
            (
                exec.site_key(),
                Verdict::Violates,
                "no bound anywhere".into(),
            ),
        ];
        let items = triage(&sites, &verdicts, &[]);
        assert_eq!(items.len(), 1, "one violate -> one item");
        assert_eq!(
            items[0].class.method, "execute",
            "labels the violating call"
        );
        assert_eq!(items[0].class.client_type, "kysely.SelectQueryBuilder");
    }

    #[test]
    fn unjudged_classes_surface_rather_than_vanish() {
        let s = vec![site("a/f.go", 1, "db.Pool", "Query")];
        let v = vec![(s[0].site_key(), Verdict::Violates, "no bound".to_string())];
        let items = triage(&s, &v, &[]);
        assert_eq!(
            items[0].disposition, "unjudged",
            "suppressing an unjudged class is a decision nobody made"
        );
    }

    #[test]
    fn low_value_classes_are_suppressed_only_when_judged_so() {
        // this test used to key the verdict on `id()` ("file:line")
        // while triage keys `by_key` on `site_key()`
        // ("file:line:client_type:method"). The verdict never rematched, so NO
        // class was ever formed and the function returned empty for reasons
        // that had nothing to do with suppression. Proved before fixing: the
        // old body was also empty with ZERO judgments, and empty with a
        // `surface` judgment that must never suppress, so the assertion would
        // have held even with the low_value filter deleted outright.
        //
        // The three arms below are what make it non-vacuous: the class must be
        // FORMED first, `surface` must NOT suppress it, and only `low_value`
        // may remove it.
        let s = vec![site("a/f.go", 1, "pgx.Tx", "Exec")];
        let v = vec![(s[0].site_key(), Verdict::Violates, "no bound".to_string())];
        let judgment = |verdict: &str| {
            vec![ClassJudgment {
                api: "pgx.Tx.Exec()".into(),
                scope: "runtime".into(),
                verdict: verdict.into(),
                severity: "low".into(),
                fix: String::new(),
                control: String::new(),
                shadow_severity: String::new(),
                provenance: Provenance::default(),
            }]
        };

        // 1. the class forms at all — without this the other two prove nothing
        let unjudged = triage(&s, &v, &[]);
        assert_eq!(
            unjudged.len(),
            1,
            "the violate must form a class to begin with"
        );
        assert_eq!(unjudged[0].disposition, "unjudged");

        // 2. a judgment that is not low_value must leave it standing
        let surfaced = triage(&s, &v, &judgment("surface"));
        assert_eq!(
            surfaced.len(),
            1,
            "only low_value suppresses, not any judgment"
        );
        assert_eq!(surfaced[0].disposition, "surface");

        // 3. and low_value removes it
        assert!(triage(&s, &v, &judgment("low_value")).is_empty());
    }

    #[test]
    fn triage_checking_names_the_control_of_an_unjudged_class_only() {
        let s = vec![
            site("a/f.go", 1, "db.Pool", "Query"),
            site("a/g.go", 2, "pgx.Tx", "Exec"),
        ];
        let v: Vec<_> = s
            .iter()
            .map(|x| (x.site_key(), Verdict::Violates, "no bound".to_string()))
            .collect();
        let j = vec![ClassJudgment {
            api: "pgx.Tx.Exec".into(),
            scope: "runtime".into(),
            verdict: "surface".into(),
            severity: "high".into(),
            fix: String::new(),
            control: "RC-043".into(),
            shadow_severity: String::new(),
            provenance: Provenance::default(),
        }];
        let items = triage_checking(&s, &v, &j, "RC-019");
        let of = |m: &str| items.iter().find(|t| t.class.method == m).unwrap();
        assert_eq!(of("Query").control, "RC-019");
        assert_eq!(of("Query").disposition, "unjudged");
        assert_eq!(of("Query").severity, "", "unjudged stays unrated");
        assert_eq!(of("Exec").control, "RC-043", "the judgment's control wins");
    }

    #[test]
    fn judgment_control_reference_flows_to_the_triaged_item() {
        // A finding is born control-mapped: the judgment names the control and
        // triage must carry it through, never invent or drop it.
        let s = vec![site("app/cfg.py", 3, "secret", "aws_access_key_id")];
        let v = vec![(
            s[0].site_key(),
            Verdict::Violates,
            "hardcoded AWS access key ID".to_string(),
        )];
        let j = vec![ClassJudgment {
            api: "secret.aws_access_key_id".into(),
            scope: "runtime".into(),
            verdict: "surface".into(),
            severity: "high".into(),
            fix: "rotate and move to a secret manager".into(),
            control: "RC-043".into(),
            shadow_severity: String::new(),
            provenance: Provenance::default(),
        }];
        let items = triage(&s, &v, &j);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].control, "RC-043");
        assert_eq!(items[0].disposition, "surface");
        // An unjudged class carries no control.
        let bare = triage(&s, &v, &[]);
        assert_eq!(bare[0].control, "");
    }

    // --- Provenance rides like control, and only as display ---

    const WITH_PROVENANCE: &str = r#"[{"api":"db.Pool.Query","scope":"runtime","verdict":"surface",
        "severity":"high","fix":"bound it","control":"RC-019","source_kind":"incident",
        "source_refs":["s3-us-east-1-2017"],"source_note":"a slow dependency held every worker"}]"#;

    #[test]
    fn provenance_rides_from_the_judgment_onto_the_item() {
        let j: Vec<ClassJudgment> = serde_json::from_str(WITH_PROVENANCE).unwrap();
        let s = vec![site("a/f.go", 1, "db.Pool", "Query")];
        let v = vec![(s[0].site_key(), Verdict::Violates, "no bound".to_string())];
        let items = triage(&s, &v, &j);
        assert_eq!(
            items[0].provenance,
            Provenance {
                source_kind: "incident".into(),
                source_refs: vec!["s3-us-east-1-2017".into()],
                source_note: "a slow dependency held every worker".into(),
            }
        );
        // An unjudged class has none.
        assert!(triage(&s, &v, &[])[0].provenance.is_empty());
    }

    #[test]
    fn a_judgment_without_provenance_reads_as_empty() {
        let j: Vec<ClassJudgment> = serde_json::from_str(
            r#"[{"api":"db.Pool.Query","scope":"runtime","severity":"high","control":"RC-019"}]"#,
        )
        .unwrap();
        assert!(j[0].provenance.is_empty());
        assert_eq!(j[0].control, "RC-019");
    }

    /// The pre-change binary read judgments into this shape, with no
    /// `deny_unknown_fields`. An artifact that carries provenance must still
    /// grade the same way there: same severity, same control, same fix.
    #[test]
    fn an_artifact_with_provenance_loads_on_the_pre_change_shape() {
        #[derive(Deserialize)]
        struct PreChange {
            api: String,
            scope: String,
            #[serde(default)]
            verdict: String,
            #[serde(default)]
            severity: String,
            #[serde(default)]
            fix: String,
            #[serde(default)]
            control: String,
        }
        let old: Vec<PreChange> = serde_json::from_str(WITH_PROVENANCE).unwrap();
        let new: Vec<ClassJudgment> = serde_json::from_str(WITH_PROVENANCE).unwrap();
        let (o, n) = (&old[0], &new[0]);
        assert_eq!(
            (
                &o.api,
                &o.scope,
                &o.verdict,
                &o.severity,
                &o.fix,
                &o.control
            ),
            (
                &n.api,
                &n.scope,
                &n.verdict,
                &n.severity,
                &n.fix,
                &n.control
            )
        );
    }

    // --- Shadow severity rides like severity, and never gates ---

    const WITH_SHADOW: &str = r#"[{"api":"quillwire.Client.fetch","scope":"runtime","verdict":"surface",
        "severity":"medium","shadow_severity":"high","fix":"bound it","control":"RC-019",
        "source_kind":"computed"}]"#;

    #[test]
    fn shadow_severity_rides_from_the_judgment_onto_the_item() {
        let j: Vec<ClassJudgment> = serde_json::from_str(WITH_SHADOW).unwrap();
        let s = vec![site("a/f.go", 1, "quillwire.Client", "fetch")];
        let v = vec![(s[0].site_key(), Verdict::Violates, "no bound".to_string())];
        let items = triage(&s, &v, &j);
        assert_eq!(items[0].severity, "medium");
        assert_eq!(items[0].shadow_severity, "high");
        assert_eq!(items[0].provenance.source_kind, "computed");
        // Absent reads as empty, judged or not.
        assert_eq!(triage(&s, &v, &[])[0].shadow_severity, "");
        let bare: Vec<ClassJudgment> = serde_json::from_str(
            r#"[{"api":"quillwire.Client.fetch","scope":"runtime","severity":"medium"}]"#,
        )
        .unwrap();
        assert_eq!(bare[0].shadow_severity, "");
    }

    #[test]
    fn every_shadow_severity_name_loads() {
        for name in SHADOW_SEVERITIES {
            let text = format!(
                r#"[{{"api":"quillwire.Client.fetch","scope":"runtime","shadow_severity":"{name}"}}]"#
            );
            let j: Vec<ClassJudgment> = serde_json::from_str(&text).unwrap();
            assert_eq!(j[0].shadow_severity, name);
        }
    }

    #[test]
    fn an_unknown_shadow_severity_fails_the_load_and_names_it() {
        let err = serde_json::from_str::<Vec<ClassJudgment>>(
            r#"[{"api":"quillwire.Client.fetch","scope":"runtime","shadow_severity":"severe"}]"#,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("quillwire.Client.fetch"), "{err}");
        assert!(err.contains("\"severe\""), "{err}");
    }

    /// The released shape, which has neither field: a judgment that carries
    /// both still loads there and grades the same way.
    #[test]
    fn a_judgment_with_shadow_severity_loads_on_the_pre_change_shape() {
        #[derive(Deserialize)]
        struct PreChange {
            api: String,
            scope: String,
            #[serde(default)]
            verdict: String,
            #[serde(default)]
            severity: String,
            #[serde(default)]
            fix: String,
            #[serde(default)]
            control: String,
            #[serde(flatten)]
            provenance: Provenance,
        }
        let old: Vec<PreChange> = serde_json::from_str(WITH_SHADOW).unwrap();
        let new: Vec<ClassJudgment> = serde_json::from_str(WITH_SHADOW).unwrap();
        let (o, n) = (&old[0], &new[0]);
        assert_eq!(
            (
                &o.api,
                &o.scope,
                &o.verdict,
                &o.severity,
                &o.fix,
                &o.control,
                &o.provenance
            ),
            (
                &n.api,
                &n.scope,
                &n.verdict,
                &n.severity,
                &n.fix,
                &n.control,
                &n.provenance
            )
        );
        assert_eq!(o.severity, "medium", "the gate still reads medium");
    }

    // --- Judgment matching is EXACT, never substring ---

    fn judgment(api: &str, verdict: &str) -> ClassJudgment {
        ClassJudgment {
            api: api.into(),
            scope: "runtime".into(),
            verdict: verdict.into(),
            severity: "low".into(),
            fix: String::new(),
            control: String::new(),
            shadow_severity: String::new(),
            provenance: Provenance::default(),
        }
    }

    /// Triage one violating site and return its disposition.
    fn disposition_of(ct: &str, method: &str, judgments: &[ClassJudgment]) -> String {
        let s = vec![site("a/f.go", 1, ct, method)];
        let v = vec![(s[0].site_key(), Verdict::Violates, "no bound".to_string())];
        triage(&s, &v, judgments)
            .first()
            .map(|t| t.disposition.clone())
            .unwrap_or_else(|| "SUPPRESSED".into())
    }

    #[test]
    fn a_judgment_for_query_row_does_not_silence_query() {
        let j = vec![judgment("db.RLSPool.QueryRow", "low_value")];
        assert_eq!(
            disposition_of("db.RLSPool", "Query", &j),
            "unjudged",
            "Query must not inherit QueryRow's judgment"
        );
        // and the judgment still applies to the class it actually names
        assert_eq!(disposition_of("db.RLSPool", "QueryRow", &j), "SUPPRESSED");
    }

    #[test]
    fn the_same_prefix_trap_in_both_directions() {
        // Exec/ExecContext, Get/GetObject, Do/Download, Send/SendMessage.
        for (judged, other) in [
            ("ExecContext", "Exec"),
            ("GetObject", "Get"),
            ("Download", "Do"),
            ("SendMessage", "Send"),
        ] {
            let j = vec![judgment(&format!("s3.Client.{judged}"), "low_value")];
            assert_eq!(
                disposition_of("s3.Client", other, &j),
                "unjudged",
                "{other} must not inherit {judged}'s judgment"
            );
        }
    }

    #[test]
    fn a_trailing_call_suffix_still_matches() {
        // The corpus writes `pgx.Tx.Exec()`; that is the shape the substring
        // match was papering over, so exact matching has to normalise it rather
        // than regress the format the judgments are authored in.
        let j = vec![judgment("pgx.Tx.Exec()", "low_value")];
        assert_eq!(disposition_of("pgx.Tx", "Exec", &j), "SUPPRESSED");
    }

    #[test]
    fn a_short_client_type_still_matches_a_fully_qualified_one() {
        // Sites carry `github.com/redis/go-redis/v9.Client`; judgments are
        // authored against the last path segment. Matching the SEGMENT is exact
        // at both ends — unlike `contains`, which also accepted `Client`.
        let j = vec![judgment("v9.Client.Get", "low_value")];
        assert_eq!(
            disposition_of("github.com/redis/go-redis/v9.Client", "Get", &j),
            "SUPPRESSED"
        );
        let loose = vec![judgment("Client.Get", "low_value")];
        assert_eq!(
            disposition_of("github.com/redis/go-redis/v9.Client", "Get", &loose),
            "unjudged",
            "a bare type name must not match every package's Client"
        );
    }

    #[test]
    fn an_unresolved_client_type_is_not_a_wildcard() {
        // Hole 2: class_of maps an empty client_type to "?", and the old guard
        // skipped the type check entirely for it — so one redis judgment
        // silenced every unknown-client Get in scope.
        let j = vec![judgment("redis.Client.Get", "low_value")];
        assert_eq!(
            disposition_of("", "Get", &j),
            "unjudged",
            "an unknown client type must not absorb an unrelated judgment"
        );
    }

    #[test]
    fn a_dotted_method_still_parses_into_the_right_halves() {
        // The content lane authors `secret.<rule_id>`, and a rule id containing
        // a dot would make a last-dot split read the client type as
        // `secret.gcp`. Anchoring on the method the class has keeps it exact.
        let j = vec![judgment("secret.gcp.api_key", "low_value")];
        assert_eq!(disposition_of("secret", "gcp.api_key", &j), "SUPPRESSED");
        // and it must still not bleed onto a neighbouring rule id
        assert_eq!(disposition_of("secret", "gcp.api_key_id", &j), "unjudged");
    }

    #[test]
    fn an_empty_method_matches_nothing() {
        // Hole 3: contains("") is always true, so a judgment with no method
        // matched every class in its scope.
        let j = vec![judgment("db.RLSPool.", "low_value")];
        assert_eq!(disposition_of("db.RLSPool", "Query", &j), "unjudged");
        assert_eq!(disposition_of("anything.Else", "Do", &j), "unjudged");
    }

    #[test]
    fn the_most_specific_judgment_wins_regardless_of_file_order() {
        // Hole 4: `find` returned FILE ORDER, so the wrong judgment could also
        // mislabel severity, fix text and the RC control code — not only
        // suppression. Order the corpus adversarially and require the same
        // answer both ways.
        let specific = ClassJudgment {
            api: "github.com/redis/go-redis/v9.Client.Get".into(),
            scope: "runtime".into(),
            verdict: "surface".into(),
            severity: "high".into(),
            fix: "bound it".into(),
            control: "RC-019".into(),
            shadow_severity: String::new(),
            provenance: Provenance::default(),
        };
        let general = judgment("v9.Client.Get", "rollup");
        for corpus in [
            vec![general.clone(), specific.clone()],
            vec![specific.clone(), general.clone()],
        ] {
            let s = vec![site(
                "a/f.go",
                1,
                "github.com/redis/go-redis/v9.Client",
                "Get",
            )];
            let v = vec![(s[0].site_key(), Verdict::Violates, "no bound".to_string())];
            let items = triage(&s, &v, &corpus);
            assert_eq!(items[0].disposition, "surface", "exact match must win");
            assert_eq!(items[0].control, "RC-019", "and carry ITS control");
            assert_eq!(items[0].severity, "high");
        }
    }

    #[test]
    fn scope_still_gates_the_match() {
        let mut j = judgment("db.RLSPool.Query", "low_value");
        j.scope = "test".into();
        // The site is under a runtime path, so a test-scoped judgment must miss.
        assert_eq!(disposition_of("db.RLSPool", "Query", &[j]), "unjudged");
    }

    #[test]
    fn class_reason_is_the_whole_rule_name_never_cut_mid_word() {
        // Regression: a 40-char cap displayed every ladder row as
        // "no bound anywhere and the search was com". The rule name is a fixed
        // phrase and must survive whole.
        let s = site("a/f.ts", 1, "kysely.RawBuilder", "execute");
        let k = class_of(&s, "no bound anywhere and the search was complete");
        assert_eq!(k.reason, "no bound anywhere and the search was complete");

        // Variable tails after ':' or ';' are site detail, not class identity:
        // the rule name alone is the class, so detail cannot fragment it.
        let a = class_of(&s, "only phase bounds: connect_timeout=5s; acquire=2s");
        let b = class_of(&s, "only phase bounds: statement_timeout=30s");
        assert_eq!(a.reason, "only phase bounds");
        assert_eq!(a, b, "same rule with different detail is ONE class");
    }

    #[test]
    fn different_scopes_do_not_share_a_class() {
        let s = vec![
            site("internal/f.go", 1, "db.Pool", "Query"),
            site("migrations/m.go", 1, "db.Pool", "Query"),
        ];
        let v: Vec<_> = s
            .iter()
            .map(|x| (x.site_key(), Verdict::Violates, "no bound".to_string()))
            .collect();
        assert_eq!(triage(&s, &v, &[]).len(), 2);
    }
}
