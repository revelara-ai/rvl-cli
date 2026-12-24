//! The `--out` structured scan document, schema `rvl-scan/v1`.
//!
//! The SHIPPED machine contract between the binary and any orchestrator
//! (`docs/out-contract.md` is the external spec; update it in the same change
//! as any edit here). It mirrors what the human ladder and COVERAGE block
//! say: the post-waiver findings, coverage with abstains by lever, the
//! per-site eval rows, the undecided sites, and the classes the loaded cache
//! judges in this repo. All of it is serialization of existing internals;
//! nothing here re-analyzes. Evolution within v1 is additive only; breaking
//! changes bump `schema`.
//!
//! Deterministic-engine truth ONLY: agent/lens findings never enter this
//! document. An orchestrator merges them downstream, provenance-tagged, with
//! engine rows authoritative.

use serde::Serialize;
use std::collections::BTreeSet;

use crate::render;

/// The `site_id` of every `structure` row: the lane judges the repository as
/// a whole, so a row is identified by its `class`, not by a location.
pub const STRUCTURE_SITE_ID: &str = "repo";

/// Which abstain lever closes an unresolved site. The same classification the
/// COVERAGE block buckets by; kept as one function so the rendered counts and
/// the per-site `undecided` rows can never disagree.
pub fn lever_of(reason: &str) -> &'static str {
    if reason.starts_with("no spec") {
        "no_spec"
    } else if reason.contains("truncated") {
        "bounds"
    } else if reason.contains("depends") || reason.contains("per-site") {
        "judge"
    } else {
        "other"
    }
}

#[derive(Serialize)]
pub struct OutDoc {
    pub schema: &'static str,
    /// Duplicates the process exit code so a consumer holding only this file
    /// knows whether the gate fired (0 no blocking finding, 3 blocking, 4
    /// code unread). 0 is not "clean": `coverage` says what went unread.
    pub exit: u8,
    pub findings: Vec<OutFinding>,
    pub coverage: OutCoverage,
    /// Every site the engine evaluated, one row per (site, verdict): the old
    /// top-level eval-rows array verbatim, one level down. The eval harness'
    /// per-site (verdict, reason) contract lives HERE; `undecided` and
    /// `covered_classes` below are projections of these rows, precomputed so
    /// an orchestrator never needs to know which verdict strings count as
    /// resolved.
    pub sites: Vec<OutSite>,
    pub undecided: Vec<OutUndecided>,
    pub covered_classes: Vec<String>,
    /// The repo-structure lane: one eval row per control
    /// (RC-033/057/058/034/070/006/027/040) with EVERY verdict, satisfies and
    /// abstain included, pre-waiver. Kept out of `sites` on purpose: these
    /// rows describe the repo, not a call site, so they must not move
    /// `coverage.resolved/total`, `undecided` or `covered_classes`. Empty
    /// when the lane did not run (`--changed-only`, or a `--retrieved`
    /// stream with no `repo_structure` record). The violations among them
    /// are also ladder rows in `findings`, post-waiver.
    pub structure: Vec<OutSite>,
    /// One row per config setting the config lane read, with its verdict,
    /// control and rule: the sites behind `coverage.config.by_key`.
    /// Pre-waiver, ordered by (format, file, line, resource, key), at most
    /// [`crate::config_lane::CONFIG_SITES_CAP`] rows. Empty when the lane did
    /// not run. Additive.
    pub config_sites: Vec<crate::config_lane::ConfigSite>,
    /// The settings the cap left out of `config_sites`.
    pub config_sites_overflow: usize,
    /// The hook-adjudication agent block verbatim when `--hook` ran; null
    /// otherwise. Provenance-tagged and separate, exactly as rendered.
    pub hook_agent: Option<String>,
    /// `scan --blend` status: complete or not, why, counts,
    /// and the BLEND block verbatim. Null when `--blend` was not given. A
    /// status report, not findings: engine rows above are never rewritten.
    pub blend: Option<crate::blend::BlendSummary>,
    /// The decision-model lane (`scanner.decision_model: on`): the model's
    /// id and weights digest, each site question it answered with its
    /// verdict, confidence and reason cell, and the controls it does not
    /// serve. Null when the lane is off. Its `violates` decisions are also
    /// advisory rows in `findings`, class `model.<control>`. Additive.
    pub decision_model: Option<crate::decision::Summary>,
    /// One row per protective site: a call where an in-code protective
    /// mechanism decides whether work proceeds (a rate limiter's `Allow`),
    /// with the function around it, where the refusal branch is. Retrieval
    /// output, never judged: no finding, no verdict, and no effect on
    /// `coverage` or `sites`. Empty when the retrievers found none. Additive.
    pub protective_sites: Vec<OutProtectiveSite>,
    /// The rules the scan ran on, so two documents tell a rules change from
    /// a code change. Additive.
    pub rules: OutRules,
}

/// The rules versions a scan used: each tier's `content_version`, the value
/// the header's `oss tier` and `spec cache` lines print, absent when the
/// tier did not load. `override` is true when `--specs-file` replaced the
/// signed cache, which then loads no tier.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct OutRules {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oss_tier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spec_cache: Option<String>,
    #[serde(rename = "override")]
    pub specs_override: bool,
}

impl OutRules {
    pub fn of(tiers: &rvl_cache::TieredLoaded) -> OutRules {
        let version = |l: &rvl_cache::Loaded| l.envelope.content_version.clone();
        OutRules {
            oss_tier: tiers.oss.as_ref().map(version),
            spec_cache: tiers.commercial.as_ref().map(version),
            specs_override: false,
        }
    }

    pub fn specs_override() -> OutRules {
        OutRules {
            specs_override: true,
            ..OutRules::default()
        }
    }
}

impl OutDoc {
    pub fn with_rules(mut self, rules: Option<&OutRules>) -> OutDoc {
        self.rules = rules.cloned().unwrap_or_default();
        self
    }

    pub fn with_decision_model(mut self, summary: Option<crate::decision::Summary>) -> OutDoc {
        self.decision_model = summary;
        self
    }

    pub fn with_protective_sites(mut self, sites: &[rvl_core::Site]) -> OutDoc {
        self.protective_sites = sites.iter().map(OutProtectiveSite::of).collect();
        self
    }
}

/// One protective site. `site` is the site key (`file:line:class:method`),
/// `class` the limiter type (`golang.org/x/time/rate.Limiter`), `mechanism`
/// what it is (`rate_limit`) and `scope` the [`rvl_core::ScopeClass`] of its
/// file, by the rule every site row uses.
#[derive(Clone, Debug, Serialize)]
pub struct OutProtectiveSite {
    pub file: String,
    pub line: u32,
    pub site: String,
    pub class: String,
    pub method: String,
    pub mechanism: String,
    pub scope: &'static str,
    pub enclosing_function: String,
}

impl OutProtectiveSite {
    fn of(s: &rvl_core::Site) -> OutProtectiveSite {
        OutProtectiveSite {
            file: s.file_path.clone(),
            line: s.line_number,
            site: s.site_key(),
            class: s.client_type.clone(),
            method: s.method.clone(),
            mechanism: s.protective_mechanism().unwrap_or_default().to_string(),
            scope: s.scope().as_str(),
            enclosing_function: s.enclosing_function_body.clone(),
        }
    }
}

/// One per-site eval row. Field names match the old top-level array exactly,
/// so harness consumers migrate by reading `.sites` instead of the document
/// root, nothing else. The `structure` rows reuse the shape with `site_id`
/// fixed to [`STRUCTURE_SITE_ID`] and `class` set to `repo_structure.RC-XXX`,
/// so the one findings loader reads both.
#[derive(Clone, Debug, Serialize)]
pub struct OutSite {
    pub site_id: String,
    pub snapshot_id: String,
    pub verdict: String,
    pub reason: String,
    pub class: String,
    /// The [`rvl_core::ScopeClass`] of the site's file, the
    /// same value an `undecided` row carries, here on every row: a consumer
    /// that samples resolved rows must be able to tell a migration from
    /// request-path code. Additive. `None`, and absent from the document, on
    /// a `structure` row, which describes the repository and has no file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<&'static str>,
}

/// One ladder row, post-waiver. `severity` is the SECTION the row renders in
/// (`blocking` | `advisory` | `suppressed`) derived by the same `classify` the
/// exit code uses; `base_severity` is the judgment's raw grade (high | medium
/// | low | "").
#[derive(Serialize)]
pub struct OutFinding {
    pub id: String,
    pub class: String,
    /// What the row is about, for the server's identity. Without
    /// it the identity is control plus title, and two rows of one class share
    /// both.
    pub subject: OutSubject,
    pub severity: &'static str,
    pub base_severity: String,
    /// The judgment's shadow severity; absent when it has none. Never read
    /// by `severity`, the gate or `exit`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub shadow_severity: String,
    /// The row is advisory today and its shadow severity would block it:
    /// [`render::would_block`]. Never read by the gate or `exit`.
    pub would_block: bool,
    pub site: String,
    pub description: String,
    pub control: String,
    pub fix: String,
    pub site_count: usize,
    pub suppressed: bool,
    pub gate_exempt: bool,
    /// The causal factor codes of `control`. Empty when the spec cache
    /// names none.
    pub factors: Vec<String>,
    /// What the row's judgment was authored from: `source_kind`,
    /// `source_refs` and `source_note`, each absent when empty. Additive and
    /// display only: never read by `severity`, the gate or `exit`.
    #[serde(flatten)]
    pub provenance: rvl_triage::Provenance,
    /// The paths, keys or names `description` counts: the uploaded
    /// finding's narrative carries them, its title never. Additive; absent
    /// when the row has no list.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
}

/// The subject of a finding, in the wire shape the server reads
/// (`{"kind", "value"}`).
#[derive(Debug, PartialEq, Eq, Serialize)]
pub struct OutSubject {
    pub kind: &'static str,
    pub value: String,
}

/// The subject kind of every engine row. The server folds the case of a
/// `config_key` value and keeps the case of a `symbol` value; a class and a
/// path are both case-sensitive, so no lane sends `config_key`.
pub const SUBJECT_KIND: &str = "symbol";

/// The subject of one ladder row: the class for a row that aggregates sites,
/// and `class@path` for a row on one site, so two rows of one class at two
/// files stay two risks. The path is the waiver path of the site (no line, no
/// config unit): an edit above the site does not move the identity. A row
/// that aggregates sites cannot name one, because its primary site is only an
/// example.
pub fn subject_of(class: &str, site: &str, site_count: usize) -> OutSubject {
    let path = crate::waiver::site_path(site).trim();
    let value = if site_count == 1 && !path.is_empty() {
        format!("{class}@{path}")
    } else {
        class.to_string()
    };
    OutSubject {
        kind: SUBJECT_KIND,
        value,
    }
}

#[derive(Serialize)]
pub struct OutAbstain {
    pub no_spec: usize,
    pub bounds: usize,
    pub judge: usize,
    pub other: usize,
}

#[derive(Serialize)]
pub struct OutLang {
    pub lang: String,
    pub state: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct OutLangCoverage {
    pub lang: String,
    pub resolved: usize,
    pub total: usize,
    pub no_spec: usize,
    /// The resolved rate is ~0 and missing specs are why: the corpus, not the
    /// scanner, is the lever for this language. A hint, never a gate.
    pub corpus_gap: bool,
}

#[derive(Serialize)]
pub struct OutRetriever {
    pub lang: String,
    pub path: String,
    pub source: String,
    /// How this helper differs from the build this binary ships, when it does
    /// and a shipped sibling exists to compare against.
    pub drift: Option<String>,
}

#[derive(Serialize)]
pub struct OutDegraded {
    pub lang: String,
    pub abstained: bool,
    pub not_installed: bool,
    pub reason: String,
}

#[derive(Serialize)]
pub struct OutConfigAbstain {
    pub no_spec: usize,
    pub outside_repo: usize,
    pub other: usize,
    /// Unjudged by design (the key ledger's vocabulary-only marker): not a
    /// lever, and never part of `no_spec` or `no_spec_keys`.
    pub vocabulary_only: usize,
}

/// The config lane's verdict counts for one (format, key). The four counts
/// of every row sum to `OutConfig::total`.
#[derive(Serialize)]
pub struct OutConfigKey {
    pub format: String,
    pub key: String,
    pub violates: usize,
    pub satisfies: usize,
    pub abstain: usize,
    pub not_applicable: usize,
}

#[derive(Serialize)]
pub struct OutConfig {
    pub resolved: usize,
    pub total: usize,
    pub abstain: OutConfigAbstain,
    pub no_spec_keys: Vec<String>,
    /// Ordered by format, then key. Additive.
    pub by_key: Vec<OutConfigKey>,
    pub unparseable_files: usize,
}

/// The repo-structure lane's verdict counts, one control each. Mirrors the
/// COVERAGE block's `structure:` line.
#[derive(Serialize)]
pub struct OutStructureCoverage {
    pub total: usize,
    pub violates: usize,
    pub satisfies: usize,
    pub abstain: usize,
    pub not_applicable: usize,
}

#[derive(Serialize)]
pub struct OutCoverage {
    pub resolved: usize,
    pub total: usize,
    pub abstain: OutAbstain,
    pub generated_skipped: usize,
    /// Generated protobuf builder call sites dropped after retrieval.
    pub proto_builders_skipped: usize,
    /// Test files the retrievers skipped, summed across languages
    ///; the per-language split is in the COVERAGE block.
    pub test_files_skipped: usize,
    /// Files a retriever parsed only partly, summed across languages.
    /// Non-zero means the site counts are a floor for those
    /// files; the per-language split is in the COVERAGE block.
    pub parse_incomplete_files: usize,
    /// The files in that count a retriever could not read at all,
    /// repo-relative. Non-empty means the scan is not clean. Left out when
    /// empty. Additive.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unread_files: Vec<String>,
    /// Workspaces scanned without their installed dependencies, summed
    /// across languages. Non-zero means those lanes resolved
    /// client types from import syntax; the per-language split is in the
    /// COVERAGE block.
    pub dependency_trees_uninstalled: usize,
    pub degraded_note: Option<String>,
    /// The scan budget ran out while code was still being read, so some code
    /// in scope went unread. Additive.
    pub scan_budget_spent: bool,
    pub lang_status: Vec<OutLang>,
    /// Resolved and no-spec counts per language. Additive.
    pub by_language: Vec<OutLangCoverage>,
    pub retrievers: Vec<OutRetriever>,
    pub degraded: Vec<OutDegraded>,
    pub config: Option<OutConfig>,
    /// The retrieval denominator per language: candidate call
    /// sites the extractor retrieved, out of every call the type checker
    /// resolved, plus the known I/O it did not retrieve. `resolved`/`total`
    /// is measured over the retrieved sites only, so quote them together.
    pub retrieval: Vec<rvl_core::RetrievalCensus>,
    /// Null when the structure lane did not run.
    pub structure: Option<OutStructureCoverage>,
}

/// A site the engine reached and abstained on, with the lever that closes it.
/// Together with `covered_classes` this is the abstain manifest an
/// orchestrator scopes its semantic pass with. `scope` is the path-derived
/// [`rvl_core::ScopeClass`], carried so a consumer can rank runtime abstains
/// above test scaffolding without re-deriving path heuristics.
#[derive(Serialize)]
pub struct OutUndecided {
    pub site: String,
    pub class: String,
    pub lever: &'static str,
    pub scope: &'static str,
}

fn lang_state_str(s: render::LangState) -> String {
    match s {
        render::LangState::Scanned => "scanned",
        render::LangState::Partial => "partial",
        render::LangState::Abstained => "abstained",
        render::LangState::Failed => "failed",
        render::LangState::Unsupported => "unsupported",
        render::LangState::NotInstalled => "not_installed",
        render::LangState::Skipped => "skipped",
    }
    .to_string()
}

/// Assemble the document from the pieces `render_scan_output` already holds.
#[allow(clippy::too_many_arguments)]
pub fn build(
    ladder: &[render::Finding],
    coverage: &render::Coverage,
    config: Option<&render::ConfigCoverage>,
    propagated: &[rvl_propagate::Finding],
    sites: &[rvl_core::Site],
    structure: &[OutSite],
    config_sites: Option<&crate::config_lane::ConfigSites>,
    hook_agent_block: Option<&str>,
    blend: Option<&crate::blend::BlendSummary>,
    exit: u8,
) -> OutDoc {
    let findings = ladder
        .iter()
        .map(|f| OutFinding {
            id: f.id.clone(),
            class: f.class_rule.clone(),
            subject: subject_of(&f.class_rule, &f.site, f.site_count),
            severity: match render::classify(f) {
                render::Section::Blocking => "blocking",
                render::Section::Advisory => "advisory",
                render::Section::Suppressed => "suppressed",
            },
            base_severity: f.severity.clone(),
            shadow_severity: f.shadow_severity.clone(),
            would_block: render::would_block(f),
            site: f.site.clone(),
            description: f.description.clone(),
            control: f.control.clone(),
            fix: f.fix.clone(),
            site_count: f.site_count,
            suppressed: f.suppressed,
            gate_exempt: f.gate_exempt,
            factors: f.factors.clone(),
            provenance: f.provenance.clone(),
            detail: f.detail.clone(),
        })
        .collect();

    let mut site_rows = Vec::with_capacity(propagated.len());
    let mut undecided = Vec::new();
    let mut covered: BTreeSet<String> = BTreeSet::new();
    for (f, s) in propagated.iter().zip(sites.iter()) {
        let class = rvl_triage::class_key_string(s);
        let scope = s.scope().as_str();
        site_rows.push(OutSite {
            site_id: f.site_id.clone(),
            snapshot_id: s.snapshot_id.clone(),
            verdict: f.verdict.as_str().to_string(),
            reason: f.reason.clone(),
            class: class.clone(),
            scope: Some(scope),
        });
        if f.verdict.is_resolved() {
            covered.insert(class);
        } else {
            undecided.push(OutUndecided {
                site: format!("{}:{}", s.file_path, s.line_number),
                class,
                lever: lever_of(&f.reason),
                scope,
            });
        }
    }

    OutDoc {
        schema: "rvl-scan/v1",
        exit,
        rules: OutRules::default(),
        findings,
        coverage: OutCoverage {
            resolved: coverage.resolved,
            total: coverage.total,
            abstain: OutAbstain {
                no_spec: coverage.abstain_no_spec,
                bounds: coverage.abstain_bounds,
                judge: coverage.abstain_judge,
                other: coverage.abstain_other,
            },
            generated_skipped: coverage.generated_skipped,
            proto_builders_skipped: coverage.proto_builders_skipped,
            test_files_skipped: coverage.test_files_skipped.iter().map(|t| t.count).sum(),
            parse_incomplete_files: coverage.parse_incomplete.iter().map(|p| p.count).sum(),
            unread_files: coverage
                .parse_incomplete
                .iter()
                .filter(|p| p.unread)
                .flat_map(|p| p.paths.iter().cloned())
                .collect(),
            dependency_trees_uninstalled: coverage
                .dependencies_uninstalled
                .iter()
                .map(|d| d.count)
                .sum(),
            degraded_note: coverage.degraded_note.clone(),
            scan_budget_spent: coverage.budget_cut,
            lang_status: coverage
                .lang_status
                .iter()
                .map(|s| OutLang {
                    lang: s.lang.clone(),
                    state: lang_state_str(s.state),
                    detail: s.detail.clone(),
                })
                .collect(),
            by_language: coverage
                .by_lang
                .iter()
                .map(|l| OutLangCoverage {
                    lang: l.lang.clone(),
                    resolved: l.resolved,
                    total: l.total,
                    no_spec: l.no_spec,
                    // The ladder prints no lever line under an empty corpus;
                    // the document must not say otherwise.
                    corpus_gap: !coverage.empty_api_corpus && l.corpus_is_the_lever(),
                })
                .collect(),
            retrievers: coverage
                .retrievers
                .iter()
                .map(|r| OutRetriever {
                    lang: r.lang.clone(),
                    path: r.path.clone(),
                    source: r.source.clone(),
                    drift: r.drift.clone(),
                })
                .collect(),
            degraded: coverage
                .degraded
                .iter()
                .map(|d| OutDegraded {
                    lang: d.lang.clone(),
                    abstained: d.abstained,
                    not_installed: d.not_installed,
                    reason: d.reason.clone(),
                })
                .collect(),
            config: config.filter(|c| !c.is_empty()).map(|c| OutConfig {
                resolved: c.resolved,
                total: c.total,
                abstain: OutConfigAbstain {
                    no_spec: c.abstain_no_spec,
                    outside_repo: c.abstain_outside_repo,
                    other: c.abstain_other,
                    vocabulary_only: c.vocabulary_only,
                },
                no_spec_keys: c.no_spec_keys.iter().cloned().collect(),
                by_key: c
                    .by_key
                    .iter()
                    .map(|((format, key), n)| OutConfigKey {
                        format: format.clone(),
                        key: key.clone(),
                        violates: n.violates,
                        satisfies: n.satisfies,
                        abstain: n.abstain,
                        not_applicable: n.not_applicable,
                    })
                    .collect(),
                unparseable_files: c.unparseable_files,
            }),
            retrieval: coverage.retrieval.clone(),
            structure: coverage.structure.map(|c| OutStructureCoverage {
                total: c.total(),
                violates: c.violates,
                satisfies: c.satisfies,
                abstain: c.abstain,
                not_applicable: c.not_applicable,
            }),
        },
        sites: site_rows,
        undecided,
        covered_classes: covered.into_iter().collect(),
        structure: structure.to_vec(),
        config_sites: config_sites.map(|c| c.rows.clone()).unwrap_or_default(),
        config_sites_overflow: config_sites.map_or(0, |c| c.overflow),
        hook_agent: hook_agent_block.map(|b| b.to_string()),
        blend: blend.cloned(),
        decision_model: None,
        protective_sites: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protective_sites_carry_the_contract_fields() {
        let site = |file: &str| rvl_core::Site {
            file_path: file.into(),
            line_number: 15,
            client_type: "golang.org/x/time/rate.Limiter".into(),
            method: "Allow".into(),
            site_kind: rvl_core::SITE_KIND_PROTECTIVE.into(),
            enclosing_function_body: "func handle() {}".into(),
            const_args: vec![rvl_core::ConstArg {
                name: rvl_core::CONST_ARG_PROTECTIVE_MECHANISM.into(),
                value: "rate_limit".into(),
                how: "aggregate".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let doc = build(
            &[],
            &render::Coverage::default(),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            0,
        )
        .with_protective_sites(&[site("svc/main.go"), site("svc/main_test.go")]);
        let v = serde_json::to_value(&doc).unwrap();
        let rows = v["protective_sites"].as_array().unwrap();
        let mut keys: Vec<&str> = rows[0]
            .as_object()
            .unwrap()
            .keys()
            .map(|k| k.as_str())
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "class",
                "enclosing_function",
                "file",
                "line",
                "mechanism",
                "method",
                "scope",
                "site"
            ]
        );
        assert_eq!(rows[0]["file"], "svc/main.go");
        assert_eq!(rows[0]["line"], 15);
        assert_eq!(
            rows[0]["site"],
            "svc/main.go:15:golang.org/x/time/rate.Limiter:Allow"
        );
        assert_eq!(rows[0]["class"], "golang.org/x/time/rate.Limiter");
        assert_eq!(rows[0]["method"], "Allow");
        assert_eq!(rows[0]["mechanism"], "rate_limit");
        assert_eq!(rows[0]["scope"], "runtime");
        assert_eq!(rows[0]["enclosing_function"], "func handle() {}");
        assert_eq!(rows[1]["scope"], "test_support");
        // Never judged: no eval row, no coverage.
        assert_eq!(v["sites"].as_array().unwrap().len(), 0);
        assert_eq!(v["coverage"]["total"], 0);
    }

    /// The document's `exit` and its blocking rows must tell the same story
    /// the process exit code tells: derived from the same `classify`.
    #[test]
    fn exit_agrees_with_blocking_rows() {
        let f = render::Finding {
            id: "abcd".into(),
            site: "a.go:1".into(),
            description: "d".into(),
            disposition: "surface".into(),
            severity: "high".into(),
            incident_count: 0,
            critical_count: 0,
            control: "RC-019".into(),
            fix: "f".into(),
            site_count: 1,
            example_sites: vec![],
            sites: vec!["a.go:1".into()],
            class_rule: "t.m".into(),
            suppressed: false,
            gate_exempt: false,
            factors: Vec::new(),
            shadow_severity: String::new(),
            provenance: Default::default(),
            detail: String::new(),
        };
        let blocked = render::blocking_count(std::slice::from_ref(&f)) > 0;
        let doc = build(
            std::slice::from_ref(&f),
            &render::Coverage::default(),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            if blocked { 3 } else { 0 },
        );
        assert_eq!(doc.exit, 3);
        assert_eq!(doc.findings[0].severity, "blocking");
        assert_eq!(
            doc.findings
                .iter()
                .filter(|x| x.severity == "blocking")
                .count()
                > 0,
            doc.exit == 3
        );
    }

    #[test]
    fn class_carries_spec_identity_verbatim() {
        let f = render::Finding {
            id: "abcd".into(),
            site: "a.go:1".into(),
            description: "d".into(),
            disposition: "surface".into(),
            severity: "low".into(),
            incident_count: 0,
            critical_count: 0,
            control: "RC-019".into(),
            fix: "f".into(),
            site_count: 1,
            example_sites: vec![],
            sites: vec!["a.go:1".into()],
            class_rule: "github.com/cli/cli/v2/api.Client.Do".into(),
            suppressed: false,
            gate_exempt: false,
            factors: Vec::new(),
            shadow_severity: String::new(),
            provenance: Default::default(),
            detail: String::new(),
        };
        let doc = build(
            std::slice::from_ref(&f),
            &render::Coverage::default(),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            0,
        );
        assert_eq!(doc.findings[0].class, "github.com/cli/cli/v2/api.Client.Do");
    }

    /// `shadow_severity` and `would_block` are reported per row and leave
    /// `severity` and `exit` as the gate decided them.
    #[test]
    fn a_row_reports_its_shadow_severity_and_would_block() {
        let mut shadowed = row("quillwire.Client.fetch", "svc/relay.go:7", 1);
        shadowed.severity = "medium".into();
        shadowed.shadow_severity = "high".into();
        let plain = row("quillwire.Client.send", "svc/relay.go:9", 1);
        let mut plain = render::Finding {
            severity: "medium".into(),
            ..plain
        };
        plain.id = "pl01".into();
        let rows = [shadowed, plain];
        assert_eq!(render::blocking_count(&rows), 0);
        let doc = build(
            &rows,
            &render::Coverage::default(),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            0,
        );
        let v = serde_json::to_value(&doc).unwrap();
        let f = &v["findings"];
        assert_eq!(f[0]["severity"], "advisory", "{v}");
        assert_eq!(f[0]["base_severity"], "medium");
        assert_eq!(f[0]["shadow_severity"], "high");
        assert_eq!(f[0]["would_block"], true);
        assert!(f[1].get("shadow_severity").is_none(), "{v}");
        assert_eq!(f[1]["would_block"], false);
        assert_eq!(v["exit"], 0);
    }

    fn row(class: &str, site: &str, site_count: usize) -> render::Finding {
        render::Finding {
            id: render::finding_id(&format!("{class}:{site}")),
            site: site.into(),
            description: "d".into(),
            disposition: "surface".into(),
            severity: "high".into(),
            incident_count: 0,
            critical_count: 0,
            control: "RC-019".into(),
            fix: "f".into(),
            site_count,
            example_sites: vec![],
            sites: vec![site.into()],
            class_rule: class.into(),
            suppressed: false,
            gate_exempt: false,
            factors: Vec::new(),
            shadow_severity: String::new(),
            provenance: Default::default(),
            detail: String::new(),
        }
    }

    fn subjects(rows: &[render::Finding]) -> Vec<serde_json::Value> {
        let doc = build(
            rows,
            &render::Coverage::default(),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            0,
        );
        let v = serde_json::to_value(&doc.findings).unwrap();
        v.as_array()
            .unwrap()
            .iter()
            .map(|f| f["subject"].clone())
            .collect()
    }

    /// two rows of one class and one control at two sites had one
    /// title, so the server gave both one identity and refused the second.
    /// The subject of a one-site row carries the file, so they stay apart.
    #[test]
    fn two_one_site_rows_of_one_class_get_two_subjects() {
        let got = subjects(&[
            row("secret.generic_api_key", "deploy/prod.env:3", 1),
            row("secret.generic_api_key", "tests/fixtures/keys.py:12", 1),
        ]);
        assert_eq!(
            got,
            vec![
                serde_json::json!({"kind": "symbol",
                    "value": "secret.generic_api_key@deploy/prod.env"}),
                serde_json::json!({"kind": "symbol",
                    "value": "secret.generic_api_key@tests/fixtures/keys.py"}),
            ]
        );
    }

    /// A row that aggregates sites is identified by its class alone: the
    /// primary site is only an example and changes between scans.
    #[test]
    fn a_row_that_aggregates_sites_has_the_class_as_subject() {
        let got = subjects(&[row("net/http.Client.Do", "internal/x/y.go:45", 3)]);
        assert_eq!(
            got,
            vec![serde_json::json!({"kind": "symbol", "value": "net/http.Client.Do"})]
        );
    }

    /// The line, the column and the config lane's unit are not identity: an
    /// edit above the site must not make a new risk.
    #[test]
    fn subject_of_a_one_site_row_carries_the_path_and_not_the_line() {
        assert_eq!(
            subject_of("t.m", "src/a.ts:12:7", 1).value,
            subject_of("t.m", "src/a.ts:90", 1).value
        );
        assert_eq!(
            subject_of(
                "github-actions.job.timeout-minutes",
                ".github/workflows/ci.yml (build)",
                1
            )
            .value,
            "github-actions.job.timeout-minutes@.github/workflows/ci.yml"
        );
    }

    /// A one-site row with no site to name keeps the class, never `class@`.
    #[test]
    fn subject_of_a_one_site_row_with_no_path_is_the_class() {
        assert_eq!(subject_of("t.m", "", 1).value, "t.m");
        assert_eq!(subject_of("t.m", "  ", 1).value, "t.m");
    }

    /// the retrieval denominator reaches the document beside
    /// resolved/total, so a consumer never quotes a coverage percentage
    /// without the extractor scope it was measured over.
    #[test]
    fn coverage_carries_the_retrieval_denominator() {
        let mut cov = render::Coverage::default();
        let mut unretrieved = std::collections::BTreeMap::new();
        unretrieved.insert("io.ReadAll".to_string(), 3);
        cov.retrieval = vec![rvl_core::RetrievalCensus {
            lang: "go".into(),
            calls_resolved: 4200,
            candidates: 97,
            unretrieved,
            ..Default::default()
        }];
        let doc = build(&[], &cov, None, &[], &[], &[], None, None, None, 0);
        let v = serde_json::to_value(&doc.coverage).unwrap();
        assert_eq!(v["retrieval"][0]["lang"], "go");
        assert_eq!(v["retrieval"][0]["candidates"], 97);
        assert_eq!(v["retrieval"][0]["calls_resolved"], 4200);
        assert_eq!(v["retrieval"][0]["unretrieved"]["io.ReadAll"], 3);
    }

    /// The per-language split reaches the document, with the same corpus-gap
    /// call the ladder's lever line makes.
    /// the per-key counts are what a per-spec fire rate is
    /// computed from, so a consumer must be able to read them without the
    /// ladder, and they must account for every config setting.
    #[test]
    fn config_by_key_carries_the_counts_and_sums_to_the_total() {
        let counts = |violates, satisfies, abstain, not_applicable| render::ConfigKeyCounts {
            violates,
            satisfies,
            abstain,
            not_applicable,
        };
        let cc = render::ConfigCoverage {
            resolved: 6,
            total: 9,
            abstain_no_spec: 3,
            by_key: [
                (
                    ("kubernetes".to_string(), "workload.replicas".to_string()),
                    counts(0, 0, 3, 0),
                ),
                (
                    (
                        "github-actions".to_string(),
                        "job.timeout-minutes".to_string(),
                    ),
                    counts(2, 3, 0, 1),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let doc = build(
            &[],
            &render::Coverage::default(),
            Some(&cc),
            &[],
            &[],
            &[],
            None,
            None,
            None,
            0,
        );
        let v = serde_json::to_value(&doc).unwrap();
        let config = &v["coverage"]["config"];
        assert_eq!(
            config["by_key"],
            serde_json::json!([
                { "format": "github-actions", "key": "job.timeout-minutes",
                  "violates": 2, "satisfies": 3, "abstain": 0, "not_applicable": 1 },
                { "format": "kubernetes", "key": "workload.replicas",
                  "violates": 0, "satisfies": 0, "abstain": 3, "not_applicable": 0 },
            ]),
            "one row per (format, key), ordered by format then key"
        );
        let sum: u64 = config["by_key"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|r| ["violates", "satisfies", "abstain", "not_applicable"].map(|k| &r[k]))
            .map(|n| n.as_u64().unwrap())
            .sum();
        assert_eq!(Some(sum), config["total"].as_u64());
    }

    #[test]
    fn by_language_carries_the_split_and_the_corpus_gap() {
        let lc = |lang: &str, resolved, total, no_spec| render::LangCoverage {
            lang: lang.into(),
            resolved,
            total,
            no_spec,
        };
        let mut cov = render::Coverage {
            by_lang: vec![lc("Go", 900, 1000, 100), lc("Python", 0, 7184, 5173)],
            ..Default::default()
        };
        let doc = build(&[], &cov, None, &[], &[], &[], None, None, None, 0);
        let v = serde_json::to_value(&doc.coverage.by_language).unwrap();
        assert_eq!(
            v,
            serde_json::json!([
                {"lang": "Go", "resolved": 900, "total": 1000, "no_spec": 100, "corpus_gap": false},
                {"lang": "Python", "resolved": 0, "total": 7184, "no_spec": 5173, "corpus_gap": true},
            ])
        );
        cov.empty_api_corpus = true;
        let doc = build(&[], &cov, None, &[], &[], &[], None, None, None, 0);
        assert!(!doc.coverage.by_language[1].corpus_gap);
    }

    /// The structure lane rides its own array: repo-level rows
    /// must not change what the site-shaped fields mean.
    #[test]
    fn structure_rows_ride_their_own_array_and_leave_sites_alone() {
        let row = |control: &str, verdict: &str| OutSite {
            site_id: STRUCTURE_SITE_ID.into(),
            snapshot_id: "snap".into(),
            verdict: verdict.into(),
            reason: "r".into(),
            class: format!("repo_structure.{control}"),
            scope: None,
        };
        let rows = [
            row("RC-033", "violates"),
            row("RC-057", "satisfies"),
            row("RC-034", "abstain"),
        ];
        let coverage = render::Coverage {
            structure: render::StructureCoverage::from_verdicts(
                rows.iter().map(|r| r.verdict.as_str()),
            ),
            ..Default::default()
        };
        let doc = build(&[], &coverage, None, &[], &[], &rows, None, None, None, 0);
        let v = serde_json::to_value(&doc).unwrap();
        assert_eq!(v["structure"].as_array().unwrap().len(), 3);
        assert_eq!(v["structure"][0]["site_id"], "repo");
        assert_eq!(v["structure"][0]["class"], "repo_structure.RC-033");
        assert_eq!(v["structure"][2]["verdict"], "abstain");
        assert_eq!(v["sites"].as_array().unwrap().len(), 0);
        assert_eq!(v["undecided"].as_array().unwrap().len(), 0);
        assert_eq!(v["covered_classes"].as_array().unwrap().len(), 0);
        assert_eq!(v["coverage"]["total"], 0);
        assert_eq!(
            v["coverage"]["structure"],
            serde_json::json!({"total": 3, "violates": 1, "satisfies": 1,
                               "abstain": 1, "not_applicable": 0})
        );
    }

    /// A scan whose structure lane did not run says so: an empty array and a
    /// null summary, never six fabricated abstains.
    #[test]
    fn no_structure_lane_is_an_empty_array_and_a_null_summary() {
        let doc = build(
            &[],
            &render::Coverage::default(),
            None,
            &[],
            &[],
            &[],
            None,
            None,
            None,
            0,
        );
        let v = serde_json::to_value(&doc).unwrap();
        assert_eq!(v["structure"], serde_json::json!([]));
        assert!(v["coverage"]["structure"].is_null());
    }

    const SCOPE_FIXTURE: [&str; 3] = [
        "zerver/lib/outgoing_http.py",
        "zerver/migrations/0260_missed_message_addresses_from_redis_to_db.py",
        "zerver/management/commands/deliver_scheduled_emails.py",
    ];

    fn scope_site(path: &str) -> rvl_core::Site {
        rvl_core::Site {
            file_path: path.to_string(),
            line_number: 7,
            client_type: "requests".to_string(),
            method: "get".to_string(),
            ..Default::default()
        }
    }

    /// The document for `sites`, every one of them judged `verdict`.
    fn doc_of(
        sites: &[rvl_core::Site],
        verdict: rvl_core::Verdict,
        reason: &str,
        structure: &[OutSite],
    ) -> serde_json::Value {
        let propagated: Vec<_> = sites
            .iter()
            .map(|s| rvl_propagate::Finding {
                site_id: s.site_key(),
                verdict,
                reason: reason.to_string(),
            })
            .collect();
        let doc = build(
            &[],
            &render::Coverage::default(),
            None,
            &propagated,
            sites,
            structure,
            None,
            None,
            None,
            0,
        );
        serde_json::to_value(&doc).unwrap()
    }

    const VIOLATES: (rvl_core::Verdict, &str) = (rvl_core::Verdict::Violates, "no bound anywhere");

    /// Every `sites` row says where its file lives, resolved rows included:
    /// `undecided` carries scope for abstains only, so a consumer that samples
    /// violating rows had no way to tell a migration from request-path code.
    #[test]
    fn every_site_row_carries_the_scope_of_its_file() {
        let sites: Vec<_> = SCOPE_FIXTURE.iter().map(|p| scope_site(p)).collect();
        let v = doc_of(&sites, VIOLATES.0, VIOLATES.1, &[]);
        let rows = v["sites"].as_array().unwrap();
        assert_eq!(rows.len(), SCOPE_FIXTURE.len());
        for (row, path) in rows.iter().zip(SCOPE_FIXTURE) {
            assert_eq!(
                row["scope"],
                rvl_core::scope_of(path).as_str(),
                "scope of {path}"
            );
        }
        // Pinned as text too, so a change to `scope_of` shows up here as a
        // change to the document. A management command is `runtime` to the
        // path classifier: nothing in its path says otherwise.
        let scopes: Vec<_> = rows.iter().map(|r| r["scope"].as_str().unwrap()).collect();
        assert_eq!(scopes, ["runtime", "migration", "runtime"]);
    }

    /// Repo evidence beats the path in the row as it does in the verdict: the
    /// row reads `Site::scope`, the one place both are consulted.
    #[test]
    fn a_site_row_takes_the_scope_override_over_the_path() {
        let mut site = scope_site("hatch_build.py");
        site.scope_override = Some(rvl_core::ScopeClass::DevOnly);
        let v = doc_of(&[site], VIOLATES.0, VIOLATES.1, &[]);
        assert_eq!(v["sites"][0]["scope"], "dev_only");
    }

    /// An abstained site appears in `sites` and in `undecided`; the two rows
    /// must name one scope.
    #[test]
    fn a_site_row_and_its_undecided_row_agree_on_scope() {
        let sites: Vec<_> = SCOPE_FIXTURE.iter().map(|p| scope_site(p)).collect();
        let v = doc_of(
            &sites,
            rvl_core::Verdict::Abstain,
            "no spec for requests.get",
            &[],
        );
        let undecided = v["undecided"].as_array().unwrap();
        assert_eq!(undecided.len(), SCOPE_FIXTURE.len());
        for (row, u) in v["sites"].as_array().unwrap().iter().zip(undecided) {
            assert_eq!(row["scope"], u["scope"]);
        }
    }

    /// A structure row describes the repository, not a file, so it has no
    /// scope to report: the key is absent, never a fabricated `runtime`.
    #[test]
    fn a_structure_row_has_no_scope() {
        let row = OutSite {
            site_id: STRUCTURE_SITE_ID.into(),
            snapshot_id: "snap".into(),
            verdict: "violates".into(),
            reason: "r".into(),
            class: "repo_structure.RC-033".into(),
            scope: None,
        };
        let v = doc_of(&[], VIOLATES.0, VIOLATES.1, &[row]);
        assert!(v["structure"][0].get("scope").is_none(), "{v}");
    }

    /// Unresolved sites land in `undecided` with the same lever the COVERAGE
    /// bucketing uses; resolved classes land in `covered_classes`.
    #[test]
    fn undecided_and_covered_partition_the_sites() {
        assert_eq!(lever_of("no spec for gcp.storage.write"), "no_spec");
        assert_eq!(lever_of("search truncated at depth 3"), "bounds");
        assert_eq!(lever_of("spec says depends"), "judge");
        assert_eq!(lever_of("mystery"), "other");
    }
}
