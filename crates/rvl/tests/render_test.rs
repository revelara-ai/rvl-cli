//! Severity-ladder output acceptance tests.

// The render module is compiled into the binary crate; the integration test
// exercises it through a thin re-export path is not available, so these unit
// tests live alongside via `include!` of the source under test.
// The binary reads fields this test does not (a row's `sites`).
#[allow(dead_code)]
#[path = "../src/render.rs"]
mod render;

use render::*;

fn f(id_seed: &str, sev: &str, disp: &str, crit: u32) -> Finding {
    Finding {
        id: finding_id(id_seed),
        site: "internal/billing/client.go:42".into(),
        description: "http.Client without Timeout".into(),
        disposition: disp.into(),
        severity: sev.into(),
        incident_count: if crit > 0 { 12 } else { 0 },
        critical_count: crit,
        control: "RC-019".into(),
        fix: "set a Timeout or thread a ctx deadline".into(),
        site_count: 3,
        example_sites: vec!["a.go:1".into(), "b.go:2".into()],
        sites: vec!["a.go:1".into(), "b.go:2".into()],
        class_rule: "pkg.T.M".into(),
        suppressed: false,
        gate_exempt: false,
        factors: Vec::new(),
        shadow_severity: String::new(),
        provenance: Default::default(),
        detail: String::new(),
    }
}

// --- color resolution ---

#[test]
fn color_auto_honors_no_color_and_tty() {
    assert!(
        !ColorMode::Auto.resolve(true, true),
        "NO_COLOR set -> no color"
    );
    assert!(
        !ColorMode::Auto.resolve(false, false),
        "not a tty -> no color"
    );
    assert!(
        ColorMode::Auto.resolve(false, true),
        "tty and no NO_COLOR -> color"
    );
    assert!(ColorMode::Always.resolve(true, false), "Always overrides");
    assert!(!ColorMode::Never.resolve(false, true), "Never overrides");
}

// --- finding id ---

#[test]
fn finding_carries_class_rule_waiver_key() {
    // The class_rule field is the waiver key threaded through to the suppress
    // path; the ladder itself just carries it.
    assert_eq!(f("x", "high", "surface", 0).class_rule, "pkg.T.M");
}

#[test]
fn finding_id_is_stable_and_short() {
    assert_eq!(
        finding_id("pkg.Client.Do:runtime"),
        finding_id("pkg.Client.Do:runtime")
    );
    assert_ne!(finding_id("a"), finding_id("b"));
    assert_eq!(finding_id("anything").len(), 4);
}

// --- severity classification ---

#[test]
fn high_surface_is_blocking_medium_is_advisory() {
    assert_eq!(classify(&f("x", "high", "surface", 0)), Section::Blocking);
    assert_eq!(classify(&f("x", "medium", "surface", 0)), Section::Advisory);
}

#[test]
fn critical_incidents_elevate_medium_to_blocking() {
    // A medium finding that matches critical corpus incidents blocks: the
    // corpus says this shape takes systems down.
    assert_eq!(classify(&f("x", "medium", "surface", 2)), Section::Blocking);
}

#[test]
fn low_value_is_suppressed_and_unjudged_is_advisory_never_blocking() {
    assert_eq!(
        classify(&f("x", "high", "low_value", 5)),
        Section::Suppressed
    );
    // An un-triaged finding must never block a commit on its own.
    let u = f("x", "", "unjudged", 0);
    assert_eq!(classify(&u), Section::Advisory);
}

// --- the exit-code predicate ---

/// Coverage is orthogonal to the blocking verdict; these tests don't assert on
/// it, so one fully-resolved value serves.
fn cov() -> Coverage {
    Coverage {
        by_lang: vec![],
        blend_incomplete: None,
        operation: GatedOperation::Commit,
        retrievers: vec![],
        empty_api_corpus: false,
        structure: None,
        decision_model: Vec::new(),
        resolved: 1,
        total: 1,
        abstain_no_spec: 0,
        generated_skipped: 0,
        proto_builders_skipped: 0,
        test_files_skipped: Vec::new(),
        parse_incomplete: Vec::new(),
        dependencies_uninstalled: Vec::new(),
        abstain_bounds: 0,
        abstain_judge: 0,
        abstain_other: 0,
        by_design: 0,
        agent_no_control: 0,
        by_design_classes: Vec::new(),
        degraded: Vec::new(),
        unread_langs: Vec::new(),
        not_installed_langs: Vec::new(),
        degraded_note: None,
        unread_fails: false,
        budget_cut: false,
        budget_ran_over: None,
        keyless: false,
        lang_status: Vec::new(),
        retrieval: Vec::new(),
    }
}

#[test]
fn blocking_count_agrees_with_the_footer_it_gates_on() {
    // `blocking_count` is what `scan` turns into its exit code. It must count
    // exactly what the ladder puts under BLOCKING — never a second opinion,
    // or the printed verdict and the process status can diverge again.
    let findings = vec![
        f("b1", "high", "surface", 0),   // blocking: base severity
        f("b2", "medium", "surface", 3), // blocking: elevated by incidents
        f("a1", "medium", "surface", 0), // advisory
        f("s1", "high", "low_value", 0), // suppressed by disposition
        f("u1", "", "unjudged", 0),      // advisory: never blocks alone
    ];
    assert_eq!(blocking_count(&findings), 2);
    assert!(render_ladder(&findings, cov(), None, "0.1s", false).contains("blocked"));

    // A waived high-severity surface finding is not blocking, so the gate
    // opens: this is the whole point of the waiver apparatus.
    let mut waived = f("w1", "high", "surface", 4);
    waived.suppressed = true;
    assert_eq!(blocking_count(&[waived.clone()]), 0);
    assert!(render_ladder(&[waived], cov(), None, "0.1s", false).contains("commit clean"));

    // Nothing at all is trivially clean.
    assert_eq!(blocking_count(&[]), 0);
}

// --- ladder ---

#[test]
fn ladder_groups_by_severity_with_blocked_footer() {
    let findings = vec![
        f("block1", "high", "surface", 2),
        f("adv1", "medium", "surface", 0),
        f("hidden", "low", "low_value", 0),
    ];
    let cov = Coverage {
        by_lang: vec![],
        blend_incomplete: None,
        operation: GatedOperation::Commit,
        retrievers: vec![],
        empty_api_corpus: false,
        structure: None,
        decision_model: Vec::new(),
        resolved: 58,
        total: 59,
        abstain_no_spec: 1,
        generated_skipped: 0,
        proto_builders_skipped: 0,
        test_files_skipped: Vec::new(),
        parse_incomplete: Vec::new(),
        dependencies_uninstalled: Vec::new(),
        abstain_bounds: 0,
        abstain_judge: 0,
        abstain_other: 0,
        by_design: 0,
        agent_no_control: 0,
        by_design_classes: Vec::new(),
        degraded: Vec::new(),
        unread_langs: Vec::new(),
        not_installed_langs: Vec::new(),
        degraded_note: None,
        unread_fails: false,
        budget_cut: false,
        budget_ran_over: None,
        keyless: false,
        lang_status: Vec::new(),
        retrieval: Vec::new(),
    };
    let out = render_ladder(&findings, cov, None, "0.4s (warm)", false);

    assert!(out.contains("BLOCKING"), "blocking section present");
    assert!(out.contains("ADVISORY"), "advisory section present");
    assert!(out.contains("COVERAGE"), "coverage section present");
    assert!(
        out.contains("58/59 API surfaces resolved (98%)"),
        "resolved counts + percent shown"
    );
    assert!(
        out.contains("1 abstain") && out.contains("1 no spec"),
        "abstain breakdown reported"
    );
    assert!(out.contains("blocked"), "footer says blocked");
    // low_value must not appear anywhere.
    assert!(
        !out.contains(&finding_id("hidden")),
        "suppressed finding must not render"
    );
    // incident evidence surfaces on the blocking finding.
    assert!(
        out.contains("12 corpus incidents") && out.contains("2 critical"),
        "incident counts shown"
    );
}

#[test]
fn suppressed_finding_is_hidden_and_counted_in_footer() {
    // A waiver-suppressed finding classifies as Suppressed regardless of its
    // base severity/disposition, stays out of the ladder body, and shows up in
    // the clean footer's suppressed count.
    let mut waived = f("waived1", "high", "surface", 2);
    waived.suppressed = true;
    assert_eq!(
        classify(&waived),
        Section::Suppressed,
        "suppressed by waiver"
    );

    let findings = vec![f("adv1", "medium", "surface", 0), waived];
    let out = render_ladder(
        &findings,
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 5,
            total: 5,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        None,
        "0.1s",
        false,
    );
    // The suppressed finding does not render in BLOCKING/ADVISORY.
    assert!(
        !out.contains(&finding_id("waived1")),
        "suppressed finding must not render in the ladder body"
    );
    assert!(!out.contains("BLOCKING"), "no blocking section");
    // Footer reports it, and still says commit clean (suppressed never blocks).
    assert!(
        out.contains("1 suppressed"),
        "footer shows suppressed count"
    );
    assert!(
        out.contains("commit clean"),
        "suppressed does not block commit"
    );
}

#[test]
fn zero_suppressed_omits_the_suppressed_footer_clause() {
    let out = render_ladder(
        &[f("adv1", "medium", "surface", 0)],
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 1,
            total: 1,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        None,
        "0.1s",
        false,
    );
    assert!(
        !out.contains("suppressed"),
        "no suppressed clause when count is 0"
    );
    assert!(out.contains("commit clean"));
}

#[test]
fn ladder_with_no_blocking_says_commit_clean() {
    let findings = vec![f("adv1", "medium", "surface", 0)];
    let out = render_ladder(
        &findings,
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 10,
            total: 10,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        None,
        "0.1s",
        false,
    );
    assert!(out.contains("commit clean"), "no blocking -> clean footer");
    assert!(!out.contains("\u{2717} blocked"), "must not claim blocked");
}

#[test]
fn no_color_mode_emits_no_ansi_escapes() {
    let out = render_ladder(
        &[f("b", "high", "surface", 1)],
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 1,
            total: 1,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        None,
        "0.1s",
        false,
    );
    assert!(
        !out.contains('\x1b'),
        "no-color output must contain no ANSI escapes"
    );
    // ...and color mode DOES emit them.
    let colored = render_ladder(
        &[f("b", "high", "surface", 1)],
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 1,
            total: 1,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        None,
        "0.1s",
        true,
    );
    assert!(
        colored.contains('\x1b'),
        "color output must contain ANSI escapes"
    );
}

#[test]
fn hook_ladder_shows_counts_not_named_incidents() {
    // The hook path shows incident COUNTS only; named incidents are reserved
    // for explain.
    let out = render_ladder(
        &[f("b", "high", "surface", 2)],
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 1,
            total: 1,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        None,
        "0.1s",
        false,
    );
    assert!(out.contains("12 corpus incidents"));
    assert!(
        !out.contains("rvl.ai/i/"),
        "named incident links belong in explain, not the ladder"
    );
}

// --- config lane coverage ---

// The per-key verdict counts are for the `--out` document.
// The COVERAGE block stays one line per lever, however many keys a repo has.
#[test]
fn per_key_counts_do_not_change_the_coverage_block() {
    let plain = ConfigCoverage {
        resolved: 2,
        total: 3,
        abstain_no_spec: 1,
        ..Default::default()
    };
    let mut keyed = plain.clone();
    keyed.by_key.insert(
        (
            "github-actions".to_string(),
            "job.timeout-minutes".to_string(),
        ),
        ConfigKeyCounts {
            violates: 1,
            satisfies: 1,
            abstain: 1,
            not_applicable: 0,
        },
    );
    let counted: usize = keyed
        .by_key
        .values()
        .map(|n| n.violates + n.satisfies + n.abstain + n.not_applicable)
        .sum();
    assert_eq!(counted, keyed.total);
    let block =
        |cc: &ConfigCoverage| render_ladder(&[], Coverage::default(), Some(cc), "0.1s", false);
    assert_eq!(block(&plain), block(&keyed));
}

#[test]
fn unjudged_keys_are_named_not_just_counted() {
    // A count says the authoring lever exists; the names say where to pull it.
    let cc = ConfigCoverage {
        resolved: 1,
        total: 3,
        abstain_no_spec: 2,
        no_spec_keys: ["github-actions workflow.concurrency".to_string()]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    let out = render_ladder(&[], Coverage::default(), Some(&cc), "0.1s", false);
    assert!(
        out.contains("unjudged keys") && out.contains("github-actions workflow.concurrency"),
        "the key itself must appear, not only its count: {out}"
    );
}

#[test]
fn vocabulary_only_keys_are_counted_apart_from_missing_specs() {
    // Both are unjudged; only one of them is a gap.
    let cc = ConfigCoverage {
        resolved: 1,
        total: 4,
        abstain_no_spec: 1,
        vocabulary_only: 2,
        ..Default::default()
    };
    let out = render_ladder(&[], Coverage::default(), Some(&cc), "0.1s", false);
    assert!(
        out.contains("1 no spec") && out.contains("2 vocabulary only"),
        "{out}"
    );
}

#[test]
fn unjudged_key_list_states_what_it_dropped() {
    // Capping is fine; capping silently would read as "that is the whole queue".
    let cc = ConfigCoverage {
        resolved: 0,
        total: 40,
        abstain_no_spec: 40,
        no_spec_keys: (0..40).map(|i| format!("fmt key{i:02}")).collect(),
        ..Default::default()
    };
    let out = render_ladder(&[], Coverage::default(), Some(&cc), "0.1s", false);
    assert!(out.contains("+28 more"), "must state the remainder: {out}");
}

#[test]
fn config_coverage_renders_resolution_abstain_levers_and_sightings() {
    let cc = ConfigCoverage {
        resolved: 3,
        total: 6,
        abstain_no_spec: 1,
        abstain_outside_repo: 2,
        abstain_other: 0,
        vocabulary_only: 0,
        unparseable_files: 1,
        no_spec_keys: Default::default(),
        by_key: Default::default(),
        sightings: vec![
            ("circleci".to_string(), 1, false),
            ("terraform".to_string(), 4, false),
        ],
    };
    let out = render_ladder(
        &[],
        Coverage {
            by_lang: vec![],
            blend_incomplete: None,
            operation: GatedOperation::Commit,
            retrievers: vec![],
            empty_api_corpus: false,
            structure: None,
            decision_model: Vec::new(),
            resolved: 1,
            total: 1,
            abstain_no_spec: 0,
            generated_skipped: 0,
            proto_builders_skipped: 0,
            test_files_skipped: Vec::new(),
            parse_incomplete: Vec::new(),
            dependencies_uninstalled: Vec::new(),
            abstain_bounds: 0,
            abstain_judge: 0,
            abstain_other: 0,
            by_design: 0,
            agent_no_control: 0,
            by_design_classes: Vec::new(),
            degraded: Vec::new(),
            unread_langs: Vec::new(),
            not_installed_langs: Vec::new(),
            degraded_note: None,
            unread_fails: false,
            budget_cut: false,
            budget_ran_over: None,
            keyless: false,
            lang_status: Vec::new(),
            retrieval: Vec::new(),
        },
        Some(&cc),
        "0.1s",
        false,
    );
    assert!(out.contains("config: 3/6 settings resolved"), "{out}");
    assert!(
        out.contains("1 no spec") && out.contains("2 set outside repo"),
        "abstain levers named: {out}"
    );
    assert!(out.contains("1 config file unparseable"), "{out}");
    assert!(
        out.contains("unsupported config formats sighted: circleci (1) \u{00b7} terraform (4)"),
        "identity-only sightings rendered: {out}"
    );
}

#[test]
fn empty_config_coverage_renders_nothing_extra() {
    let empty = ConfigCoverage::default();
    let base = |cfg| {
        render_ladder(
            &[],
            Coverage {
                by_lang: vec![],
                blend_incomplete: None,
                operation: GatedOperation::Commit,
                retrievers: vec![],
                empty_api_corpus: false,
                structure: None,
                decision_model: Vec::new(),
                resolved: 1,
                total: 1,
                abstain_no_spec: 0,
                generated_skipped: 0,
                proto_builders_skipped: 0,
                test_files_skipped: Vec::new(),
                parse_incomplete: Vec::new(),
                dependencies_uninstalled: Vec::new(),
                abstain_bounds: 0,
                abstain_judge: 0,
                abstain_other: 0,
                by_design: 0,
                agent_no_control: 0,
                by_design_classes: Vec::new(),
                degraded: Vec::new(),
                unread_langs: Vec::new(),
                not_installed_langs: Vec::new(),
                degraded_note: None,
                unread_fails: false,
                budget_cut: false,
                budget_ran_over: None,
                keyless: false,
                lang_status: Vec::new(),
                retrieval: Vec::new(),
            },
            cfg,
            "0.1s",
            false,
        )
    };
    assert_eq!(
        base(None),
        base(Some(&empty)),
        "an empty lane leaves the ladder untouched"
    );
}

// --- explain ---

#[test]
fn explain_shows_named_incidents_control_and_fix() {
    let finding = f("e", "high", "surface", 2);
    let incidents = vec![
        (
            "Cloudflare outage 2025-11-18".to_string(),
            true,
            "rvl.ai/i/inc-ej6".to_string(),
        ),
        (
            "AWS us-east-1 2025-10-20".to_string(),
            true,
            "rvl.ai/i/inc-xzt".to_string(),
        ),
    ];
    let out = render_explain(&finding, &incidents, false);
    assert!(
        out.contains("Cloudflare outage 2025-11-18"),
        "named incident shown"
    );
    assert!(out.contains("(critical)"), "criticality shown");
    assert!(out.contains("rvl.ai/i/inc-ej6"), "incident link shown");
    assert!(out.contains("RC-019"), "control shown");
    assert!(out.contains("set a Timeout"), "fix shown");
    assert!(
        out.contains(&format!("rvl suppress {}", finding.id)),
        "suppress hint shown"
    );
}

#[test]
fn sightings_split_unsupported_formats_from_supported_ones_with_nothing_to_take() {
    let cc = ConfigCoverage {
        resolved: 288,
        total: 910,
        sightings: vec![
            ("kubernetes".to_string(), 109, true),
            ("skaffold".to_string(), 13, false),
        ],
        ..Default::default()
    };
    let out = render_ladder(&[], Coverage::default(), Some(&cc), "0.1s", false);

    let unsupported = out
        .lines()
        .find(|l| l.contains("unsupported config formats sighted"))
        .unwrap_or_default();
    assert!(
        unsupported.contains("skaffold (13)"),
        "a format with no retriever belongs in the authoring queue: {out}"
    );
    assert!(
        !unsupported.contains("kubernetes"),
        "a SUPPORTED format must never be listed as unsupported: {out}"
    );

    let supported = out
        .lines()
        .find(|l| l.contains("supported formats, nothing to retrieve"))
        .unwrap_or_default();
    assert!(
        supported.contains("kubernetes (109)"),
        "the count is still reported, under an accurate label: {out}"
    );
    assert!(
        !supported.contains("skaffold"),
        "the two categories must not bleed: {out}"
    );
}

// Neither line may appear when its category is empty -- a heading with nothing
// under it reads as a finding of its own.
#[test]
fn a_category_with_no_sightings_prints_no_line() {
    let only_supported = ConfigCoverage {
        resolved: 1,
        total: 1,
        sightings: vec![("kubernetes".to_string(), 4, true)],
        ..Default::default()
    };
    let out = render_ladder(
        &[],
        Coverage::default(),
        Some(&only_supported),
        "0.1s",
        false,
    );
    assert!(
        !out.contains("unsupported config formats sighted"),
        "no unsupported formats were sighted, so that line must be absent: {out}"
    );
    assert!(
        out.contains("supported formats, nothing to retrieve"),
        "{out}"
    );
}

// An empty G1 lane used to abort the whole scan with exit 1,
// "the scan could not complete". In hook mode that is the ORDINARY case: a
// commit whose changed files carry no retrievable call site. The scan ran
// fine; it had nothing to look at, and it must say so rather than either
// printing a meaningless 0/0 or failing the commit.
#[test]
fn an_empty_g1_lane_says_so_instead_of_rendering_a_meaningless_zero() {
    let out = render_ladder(&[], Coverage::default(), None, "0.1s", false);
    assert!(
        out.contains("no API call sites in scope"),
        "an empty lane must state it ran and found nothing: {out}"
    );
    assert!(
        !out.contains("0/0 API surfaces resolved"),
        "a bare 0/0 tells the reader nothing: {out}"
    );
    assert!(
        out.contains("0 code sites scanned (none in scope)"),
        "nothing to scan is a passing result, never a failure: {out}"
    );
}

// The other lanes must survive an empty G1 lane. The old abort discarded their
// findings along with everything else, which is how a config-only change lost
// its config findings.
#[test]
fn config_and_degradation_still_render_when_there_are_no_call_sites() {
    let cc = ConfigCoverage {
        resolved: 516,
        total: 871,
        abstain_no_spec: 279,
        ..Default::default()
    };
    let cov = Coverage {
        retrievers: vec![],
        empty_api_corpus: false,
        degraded: vec![DegradedLang {
            lang: "C#".into(),
            abstained: false,
            not_installed: false,
            reason: "no csindex helper found".into(),
        }],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, Some(&cc), "0.1s", false);
    assert!(
        out.contains("no API call sites in scope"),
        "empty G1 lane still reported: {out}"
    );
    assert!(
        out.contains("config: 516/871 settings resolved"),
        "the config lane has its own findings and must still render: {out}"
    );
    assert!(
        out.contains("C#") && out.contains("retriever failed"),
        "a degraded language is the REASON G1 can be empty, so it must show: {out}"
    );
}

// Found on example-org/example-repo: the incremental pass degraded (pyindex
// failed on a 7690-file Python repo) and the coverage line still read "no API
// call sites in scope -- nothing to resolve". There WERE call sites; the
// retriever never got to them. Printing the two alike is the exact confusion
// this change exists to remove, and the first fix reintroduced it in the other
// direction.
#[test]
fn an_empty_lane_after_a_degraded_pass_says_incomplete_not_nothing_to_resolve() {
    let cov = Coverage {
        retrievers: vec![],
        empty_api_corpus: false,
        degraded_note: Some("retrieval failed (running retriever helper `python3`)".into()),
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("INCOMPLETE") && out.contains("python3"),
        "an empty lane after a failed retrieval must say it never looked: {out}"
    );
    assert!(
        !out.contains("nothing to resolve"),
        "'nothing to resolve' is a false claim when retrieval failed: {out}"
    );
}

// The truthful case must keep its truthful wording.
#[test]
fn an_empty_lane_with_no_degradation_still_reads_as_nothing_to_scan() {
    let out = render_ladder(&[], Coverage::default(), None, "0.1s", false);
    assert!(out.contains("nothing to resolve"), "{out}");
    assert!(!out.contains("INCOMPLETE"), "{out}");
}

// The COVERAGE line above was fixed by an earlier change; the FOOTER was not,
// and the footer is the line a committer reads. A machine with no `python3`
// got "call-site lane INCOMPLETE" three lines above a green
// "0 advisory - commit clean", and passed an unbounded `requests.get`.
#[test]
fn an_empty_lane_after_a_degraded_pass_does_not_render_the_clean_verdict() {
    let cov = Coverage {
        degraded_note: Some("every detected language failed to retrieve".into()),
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        !out.contains("commit clean"),
        "a scan that read nothing may not report a clean commit: {out}"
    );
    assert!(
        out.contains("NOT CLEAN") && out.contains("nothing was scanned"),
        "the verdict line must carry the fact, not just the coverage block: {out}"
    );
    assert!(
        out.contains("fails open"),
        "and must say the commit is still allowed, or the reader reads it as a block: {out}"
    );
    // When the languages that went unread are known, the line names them.
    let cov = Coverage {
        degraded_note: Some("every detected language failed to retrieve".into()),
        unread_langs: vec!["Java".into()],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("NOT CLEAN \u{2014} nothing was scanned (Java not read; see COVERAGE)"),
        "{out}"
    );
}

// The genuinely empty scope is not a failure: "nothing to scan"
// and "could not scan" are opposite statements and this is the first. It is
// not "clean" either: zero code sites vouch for nothing, so the line says that
// none were in scope.
#[test]
fn an_empty_lane_with_nothing_to_scan_says_so_instead_of_clean() {
    let out = render_ladder(&[], Coverage::default(), None, "0.1s", false);
    assert!(
        out.contains("0 code sites scanned (none in scope)"),
        "{out}"
    );
    assert!(!out.contains("clean"), "{out}");
}

// THE DONE-WHEN. A run that resolved no code site never prints "clean",
// whichever of the three ways it got there: nothing in scope, code unread on
// a full scan (fails open), code unread on the incremental gate (exits 4). The
// last names the next step, and the exit predicate agrees with the footer.
#[test]
fn a_run_with_zero_code_sites_never_prints_clean() {
    let unread = |unread_fails| Coverage {
        degraded_note: Some("retrieval failed (helper `tsindex`)".into()),
        unread_fails,
        ..Default::default()
    };
    for (cov, exits) in [
        (Coverage::default(), false),
        (unread(false), false),
        (unread(true), true),
    ] {
        assert_eq!(cov.total, 0);
        assert_eq!(cov.unread_exit(), exits);
        let out = render_ladder(&[], cov, None, "0.1s", false);
        assert!(!out.contains("clean"), "0 code sites called clean: {out}");
        assert!(out.contains("nothing was scanned") || out.contains("0 code sites scanned"));
    }
    let out = render_ladder(&[], unread(true), None, "0.1s", false);
    assert!(
        out.contains("NOT CLEAN") && out.contains("0 code sites scanned"),
        "{out}"
    );
    assert!(
        out.contains("run `rvl scan .`"),
        "names the next step: {out}"
    );
    assert!(!out.contains("fails open"), "this one does not: {out}");
}

// A PARTIAL pass is fail-open by design: sites WERE scanned, the skipped
// language is named above, and the verdict stays clean. Calling this "not
// clean" would spend the word on the ordinary case.
#[test]
fn a_partial_pass_keeps_the_clean_verdict() {
    let cov = Coverage {
        resolved: 10,
        total: 12,
        degraded_note: Some("retrieval failed (helper `python3`)".into()),
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(out.contains("commit clean"), "{out}");
    assert!(out.contains("PARTIAL"), "the reader is still told: {out}");
}

// Blocking findings still own the verdict line: an incomplete scan that found
// something anyway is blocked, not merely "not clean".
#[test]
fn a_blocking_finding_still_wins_the_verdict_line_over_an_incomplete_scan() {
    let f = f("blocking", "high", "surface", 1);
    let cov = Coverage {
        degraded_note: Some("every detected language failed to retrieve".into()),
        ..Default::default()
    };
    let out = render_ladder(&[f], cov, None, "0.1s", false);
    assert!(out.contains("blocked"), "{out}");
    assert!(!out.contains("NOT CLEAN"), "{out}");
}

// A PARTIAL pass must be flagged too: the percentage describes the reused
// portion, not the repo, and a reader comparing it to a previous run would
// otherwise read a retrieval failure as a coverage regression.
#[test]
fn a_partial_pass_flags_that_coverage_describes_less_than_the_repo() {
    let cov = Coverage {
        retrievers: vec![],
        empty_api_corpus: false,
        resolved: 10,
        total: 12,
        degraded_note: Some("retrieval failed (helper `python3`)".into()),
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("PARTIAL") && out.contains("10/12"),
        "a partial pass reports its number AND that it is partial: {out}"
    );
}

// Silence must never be ambiguous. Before this, a
// language that ran and found nothing, one whose helper declined, and one
// nothing here can read all produced the same output: none. On a Rust repo with
// four C files, cindex parsed all four and correctly found no I/O, and the
// report mentioned C nowhere.
#[test]
fn every_language_seen_is_named_including_the_ones_that_found_nothing() {
    let cov = Coverage {
        retrievers: vec![],
        empty_api_corpus: false,
        resolved: 100,
        total: 200,
        lang_status: vec![
            LangStatus {
                lang: "Rust".into(),
                state: LangState::Scanned,
                detail: "853".into(),
            },
            // The case that used to vanish: ran, looked, found nothing.
            LangStatus {
                lang: "C/C++".into(),
                state: LangState::Scanned,
                detail: "0".into(),
            },
            LangStatus {
                lang: "TypeScript".into(),
                state: LangState::Abstained,
                detail: "no installed node_modules".into(),
            },
            LangStatus {
                lang: "Ruby".into(),
                state: LangState::Unsupported,
                detail: "412 files".into(),
            },
        ],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(out.contains("Rust 853 sites"), "{out}");
    assert!(
        out.contains("C/C++ 0 sites"),
        "a clean zero must be VISIBLE, not silent: {out}"
    );
    assert!(out.contains("TypeScript abstained"), "{out}");
    assert!(
        out.contains("Ruby not supported (412 files)"),
        "the third state must be reported: {out}"
    );
}

// A helper that parsed a unit only partly (for C/C++, a header
// that is not installed made clang drop whole statements, calls and all) must
// not print a zero that reads like the clean one above. The line names the
// loss and goes yellow, like a failure: both change what the numbers mean.
#[test]
fn a_partial_parse_is_not_rendered_like_a_clean_zero() {
    let cov = Coverage {
        lang_status: vec![LangStatus {
            lang: "C/C++".into(),
            state: LangState::Partial,
            detail: "0 sites, INCOMPLETE: 1 of 1 translation unit had parse errors".into(),
        }],
        ..Default::default()
    };
    let out = render_lang_status(&cov, false);
    assert!(
        out.contains("C/C++ 0 sites, INCOMPLETE: 1 of 1 translation unit"),
        "{out}"
    );
    let colored = render_lang_status(&cov, true);
    assert!(
        colored.contains("\u{1b}[33m"),
        "a partial lane is yellow: {colored:?}"
    );
}

#[test]
fn a_failed_language_is_distinguishable_from_one_that_abstained() {
    let cov = Coverage {
        retrievers: vec![],
        empty_api_corpus: false,
        lang_status: vec![
            LangStatus {
                lang: "Python".into(),
                state: LangState::Failed,
                detail: "helper missing".into(),
            },
            LangStatus {
                lang: "Go".into(),
                state: LangState::Abstained,
                detail: "no modules".into(),
            },
        ],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(out.contains("Python FAILED"), "{out}");
    assert!(out.contains("Go abstained"), "{out}");
    assert!(
        !out.contains("Go FAILED") && !out.contains("Python abstained"),
        "an abstention is the tool working; a failure is not: {out}"
    );
}

// Nothing seen means no line at all: an empty roll-call heading reads as a
// finding of its own.
#[test]
fn no_languages_seen_prints_no_roll_call() {
    let out = render_ladder(&[], Coverage::default(), None, "0.1s", false);
    assert!(!out.contains("languages:"), "{out}");
}

// Under --changed-only a repo-wide config finding in a file the
// change never touched stays VISIBLE -- the whole-tree view is what makes the
// config lane worth having -- but must not fail a commit that did not introduce
// it. Scope the gate, not the report.
#[test]
fn a_gate_exempt_finding_is_shown_but_can_never_block() {
    let mut f = f("cfg1", "high", "surface", 5); // would otherwise be BLOCKING twice over
    f.gate_exempt = true;
    assert_eq!(classify(&f), Section::Advisory);
    assert_eq!(blocking_count(&[f.clone()]), 0);

    let out = render_ladder(&[f], Coverage::default(), None, "0.1s", false);
    assert!(
        out.contains(&finding_id("cfg1")),
        "an exempt finding must still be reported: {out}"
    );
    assert!(!out.contains("blocked"), "{out}");
}

// The exemption must not resurrect something a waiver suppressed.
#[test]
fn gate_exempt_does_not_override_a_waiver() {
    let mut f = f("cfg2", "high", "surface", 0);
    f.gate_exempt = true;
    f.suppressed = true;
    assert_eq!(classify(&f), Section::Suppressed);
}

// And a normal finding is untouched: the exemption is opt-in per finding.
#[test]
fn a_normal_high_severity_finding_still_blocks() {
    let f = f("norm", "high", "surface", 0);
    assert_eq!(classify(&f), Section::Blocking);
    assert_eq!(blocking_count(&[f]), 1);
}

// A missing helper or toolchain is neither a failure nor an
// abstention: nothing crashed and nothing was declined, the machine is simply
// not set up. The two ask opposite things of the reader -- a failure is a
// defect to report, a missing prerequisite is a command to run -- so they must
// not render alike. Shipping the binary is necessary and NOT sufficient:
// rustindex ships and still needs a rustup component.
#[test]
fn a_missing_helper_reads_as_not_installed_not_as_a_failure() {
    let cov = Coverage {
        retrievers: vec![],
        empty_api_corpus: false,
        lang_status: vec![
            LangStatus {
                lang: "Go".into(),
                state: LangState::NotInstalled,
                detail: "no goindex helper found".into(),
            },
            LangStatus {
                lang: "Python".into(),
                state: LangState::Failed,
                detail: "crashed".into(),
            },
        ],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(out.contains("Go helper not installed"), "{out}");
    assert!(out.contains("Python FAILED"), "{out}");
    assert!(
        !out.contains("Go FAILED"),
        "an absent tool must not read as a broken one: {out}"
    );
}

// A language found only in test material is not scanned, and
// the roll-call must say so with the count and the flag that scans it: the
// reader has to be able to tell "skipped on purpose" from "scanned and clean",
// and to undo the skip when the test paths hold real sources.
#[test]
fn a_skipped_language_is_named_with_its_file_count_and_the_lever() {
    let cov = Coverage {
        lang_status: vec![
            LangStatus {
                lang: "Go".into(),
                state: LangState::Scanned,
                detail: "12".into(),
            },
            LangStatus {
                lang: "Rust".into(),
                state: LangState::Skipped,
                detail: "1 file".into(),
            },
        ],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("Rust skipped (1 file, test material only; --include-tests scans it)"),
        "{out}"
    );
    assert!(!out.contains("Rust FAILED"), "{out}");
    assert!(!out.contains("Rust 1 file sites"), "{out}");
}

// --- test files skipped ---

#[test]
fn skipped_test_files_are_reported_per_language_and_zero_is_silent() {
    // Excluding files without saying so reads as having scanned them, so
    // the count is printed per language, in the same dim register as the
    // machine-generated line. A zero prints nothing: an absent line means
    // nothing was skipped, not that nothing was looked at.
    let mut c = cov();
    c.test_files_skipped = vec![
        TestFilesSkipped {
            lang: "TypeScript".into(),
            count: 12,
        },
        TestFilesSkipped {
            lang: "Python".into(),
            count: 1,
        },
    ];
    let out = render_lang_status(&c, false);
    assert!(
        out.contains(
            "  TypeScript: 12 test files skipped (tests are not scanned for API surfaces)"
        ),
        "got: {out}"
    );
    assert!(
        out.contains("  Python: 1 test file skipped (tests are not scanned for API surfaces)"),
        "singular for one: {out}"
    );
    let quiet = render_lang_status(&cov(), false);
    assert!(
        !quiet.contains("test file"),
        "zero must print nothing: {quiet}"
    );
}

// --- files parsed incompletely ---

#[test]
fn incompletely_parsed_files_are_reported_per_language_in_the_warning_color() {
    // The incremental path has no roll-call, so this line is the only place
    // a hook scan can say that a file's zero is not a complete zero.
    let mut c = cov();
    c.parse_incomplete = vec![ParseIncomplete {
        lang: "C/C++".into(),
        count: 1,
        ..Default::default()
    }];
    let out = render_lang_status(&c, false);
    assert!(
        out.contains(
            "  C/C++: 1 file INCOMPLETE: parse errors (a header not found or an \
             undeclared identifier); calls clang could not build are not counted"
        ),
        "got: {out}"
    );
    assert!(
        render_lang_status(&c, true).contains("\u{1b}[33m"),
        "an incomplete parse changes what the numbers mean: yellow"
    );
    c.parse_incomplete[0].count = 3;
    assert!(
        render_lang_status(&c, false).contains("  C/C++: 3 files INCOMPLETE: "),
        "plural for many"
    );
    assert!(
        !render_lang_status(&cov(), false).contains("INCOMPLETE"),
        "zero must print nothing"
    );
}

#[test]
fn the_incomplete_line_is_not_repeated_under_a_roll_call_that_says_it() {
    // The full scan's roll-call already marks the lane partial, with the
    // causes. Saying it twice would read as two different problems.
    let mut c = cov();
    c.lang_status = vec![LangStatus {
        lang: "C/C++".into(),
        state: LangState::Partial,
        detail: "0 sites, INCOMPLETE: 1 of 1 translation unit had parse errors".into(),
    }];
    c.parse_incomplete = vec![ParseIncomplete {
        lang: "C/C++".into(),
        count: 1,
        ..Default::default()
    }];
    let out = render_lang_status(&c, false);
    assert_eq!(out.matches("INCOMPLETE").count(), 1, "got: {out}");
}

#[test]
fn a_file_a_helper_could_not_read_is_named_and_the_verdict_is_not_clean() {
    let mut c = cov();
    c.parse_incomplete = vec![ParseIncomplete {
        lang: "Python".into(),
        count: 1,
        paths: vec!["svc/broken.py".into()],
        unread: true,
    }];
    let out = render_lang_status(&c, false);
    assert!(
        out.contains(
            "  Python: 1 file NOT READ (could not be parsed); its calls are not scanned: \
             svc/broken.py"
        ),
        "got: {out}"
    );
    assert!(
        !out.contains("clang"),
        "the C/C++ cause is not the cause: {out}"
    );
    assert_eq!(c.unread_files(), 1);
    // Five names at most, then how many more.
    c.parse_incomplete[0].paths = (1..=7).map(|i| format!("m{i}.py")).collect();
    c.parse_incomplete[0].count = 7;
    assert!(
        render_lang_status(&c, false).contains(
            "7 files NOT READ (could not be parsed); their calls are not scanned: \
             m1.py, m2.py, m3.py, m4.py, m5.py and 2 more"
        ),
        "{}",
        render_lang_status(&c, false)
    );
}

#[test]
fn a_partly_parsed_c_file_does_not_make_the_verdict_not_clean() {
    let mut c = cov();
    c.parse_incomplete = vec![ParseIncomplete {
        lang: "C/C++".into(),
        count: 1,
        paths: vec!["src/a.c".into()],
        unread: false,
    }];
    assert_eq!(c.unread_files(), 0);
}

// --- the retrieval denominator ---

fn go_census(candidates: usize, calls: usize, readall: usize) -> rvl_core::RetrievalCensus {
    let mut unretrieved = std::collections::BTreeMap::new();
    if readall > 0 {
        unretrieved.insert("io.ReadAll".to_string(), readall);
    }
    rvl_core::RetrievalCensus {
        lang: "go".into(),
        calls_resolved: calls,
        candidates,
        unretrieved,
        ..Default::default()
    }
}

/// Coverage is resolution over RETRIEVED sites. The retrieval denominator
/// prints beside it, with the known I/O the extractor tables do not
/// retrieve, so "97% resolved" can no longer read as a statement about the
/// whole repo.
#[test]
fn coverage_prints_the_retrieval_denominator_and_known_unretrieved_io() {
    let mut c = cov();
    c.retrieval = vec![go_census(97, 4200, 3)];
    let out = render_ladder(&[], c, None, "0.1s", false);
    assert!(out.contains("1/1 API surfaces resolved"), "{out}");
    assert!(
        out.contains("go retrieval: 97 candidate call sites of 4200 resolved calls (2.3%)"),
        "{out}"
    );
    assert!(
        out.contains("known I/O not retrieved: io.ReadAll 3"),
        "{out}"
    );
}

/// The denominator is a fact about the repo, not about the sites in scope:
/// it prints even when the resolution line has nothing to count.
#[test]
fn retrieval_denominator_prints_when_no_site_is_in_scope() {
    let mut c = cov();
    c.resolved = 0;
    c.total = 0;
    c.retrieval = vec![go_census(0, 12, 0)];
    let out = render_ladder(&[], c, None, "0.1s", false);
    assert!(
        out.contains("go retrieval: 0 candidate call sites of 12 resolved calls (0.0%)"),
        "{out}"
    );
    assert!(out.contains("known I/O not retrieved: none"), "{out}");
}

/// Protective sites are counted on a line of their own, and only when the
/// helper retrieved some: they are listed in `--out`, never judged.
#[test]
fn coverage_counts_protective_sites_beside_the_census() {
    let mut c = cov();
    let mut census = go_census(97, 4200, 0);
    census.protective_sites = 2;
    c.retrieval = vec![census];
    let out = render_ladder(&[], c, None, "0.1s", false);
    assert!(
        out.contains("go protective sites (rate limiter decisions, not judged): 2"),
        "{out}"
    );
    let mut c = cov();
    c.retrieval = vec![go_census(97, 4200, 0)];
    let out = render_ladder(&[], c, None, "0.1s", false);
    assert!(!out.contains("protective sites"), "{out}");
}

/// No census (an older helper, a language that does not measure it) prints
/// no retrieval line: absent is not zero.
#[test]
fn no_census_prints_no_retrieval_line() {
    let out = render_ladder(&[], cov(), None, "0.1s", false);
    assert!(!out.contains("retrieval:"), "{out}");
}

// --- per-language coverage split and lever ---
//
// A language whose no-spec rate is ~100% is a statement about the CORPUS, not
// about the scanner, and the coverage block has to say so itself.

fn lc(lang: &str, resolved: usize, total: usize, no_spec: usize) -> LangCoverage {
    LangCoverage {
        lang: lang.into(),
        resolved,
        total,
        no_spec,
    }
}

#[test]
fn coverage_splits_resolved_and_no_spec_per_language() {
    let cov = Coverage {
        resolved: 900,
        total: 8184,
        abstain_no_spec: 5273,
        abstain_bounds: 2011,
        by_lang: vec![lc("Go", 900, 1000, 100), lc("Python", 0, 7184, 5173)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("by language: Go 900/1000 resolved (100 no spec) \u{00b7} Python 0/7184 resolved (5173 no spec)"),
        "{out}"
    );
}

#[test]
fn a_language_with_nothing_resolved_names_the_corpus_as_the_lever() {
    let cov = Coverage {
        resolved: 900,
        total: 8184,
        abstain_no_spec: 5273,
        abstain_bounds: 2011,
        by_lang: vec![lc("Go", 900, 1000, 100), lc("Python", 0, 7184, 5173)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains(
            "Python: 0/7184 resolved \u{2014} the spec corpus carries no specs matching this language's ecosystem"
        ),
        "{out}"
    );
    assert!(
        !out.contains("Go: 900/1000"),
        "a healthy language gets no lever line: {out}"
    );
}

// "~0", not only an exact zero: a handful of stdlib hits in thousands of sites
// is the same corpus statement. The wording must not claim "no specs" though.
#[test]
fn a_near_zero_resolved_rate_is_named_without_claiming_an_exact_zero() {
    let cov = Coverage {
        resolved: 12,
        total: 7184,
        abstain_no_spec: 7172,
        by_lang: vec![lc("Python", 12, 7184, 7172)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("Python: 12/7184 resolved \u{2014} the spec corpus carries almost no specs matching this language's ecosystem"),
        "{out}"
    );
    assert!(
        !out.contains("by language:"),
        "one language: the split would only restate the aggregate line: {out}"
    );
}

// The sentence blames the corpus, so it may only print when no-spec IS the
// cause. Zero resolved because every bound was unresolvable is another lever.
#[test]
fn no_corpus_lever_when_the_zero_is_not_a_no_spec_zero() {
    let cov = Coverage {
        resolved: 0,
        total: 400,
        abstain_no_spec: 10,
        abstain_bounds: 390,
        by_lang: vec![lc("Python", 0, 400, 10)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(!out.contains("spec corpus carries"), "{out}");
}

// Three sites with nothing resolved is not evidence about an ecosystem.
#[test]
fn no_corpus_lever_for_a_handful_of_sites() {
    let cov = Coverage {
        resolved: 50,
        total: 53,
        abstain_no_spec: 3,
        by_lang: vec![lc("Go", 50, 50, 0), lc("Python", 0, 3, 3)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(!out.contains("spec corpus carries"), "{out}");
    assert!(out.contains("Python 0/3 resolved (3 no spec)"), "{out}");
}

// An empty commercial cache already has its own line, and it is the truer one:
// the corpus is empty for EVERY language, which is a sync problem and not a
// per-ecosystem minting gap.
#[test]
fn no_corpus_lever_when_the_whole_api_corpus_is_empty() {
    let cov = Coverage {
        resolved: 0,
        total: 500,
        abstain_no_spec: 500,
        empty_api_corpus: true,
        by_lang: vec![lc("Python", 0, 500, 500)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(
        out.contains("0 API specs in the commercial spec cache"),
        "{out}"
    );
    assert!(!out.contains("spec corpus carries"), "{out}");
}

// A hint, never a gate: the footer verdict is unchanged by the lever line.
#[test]
fn the_corpus_lever_does_not_change_the_verdict() {
    let cov = Coverage {
        resolved: 0,
        total: 7184,
        abstain_no_spec: 7184,
        by_lang: vec![lc("Python", 0, 7184, 7184)],
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(out.contains("spec corpus carries"), "{out}");
    assert!(
        out.contains("\u{2713} 0 advisory \u{00b7} 7184 API call sites not checked (no spec)"),
        "{out}"
    );
}

// --- dependency trees not installed ---

#[test]
fn uninstalled_dependencies_are_named_per_language_and_zero_is_silent() {
    // "TypeScript 900 sites" reads the same for a tree resolved from the
    // installed packages and one resolved from import syntax alone. The
    // second is a weaker scan, so the lane says which one it was.
    let mut c = cov();
    c.dependencies_uninstalled = vec![
        DependenciesUninstalled {
            lang: "TypeScript".into(),
            count: 2,
        },
        DependenciesUninstalled {
            lang: "retrieved stream".into(),
            count: 1,
        },
    ];
    let out = render_lang_status(&c, false);
    assert!(
        out.contains(
            "  TypeScript: 2 workspaces without installed dependencies \
             (client types resolved from import syntax: medium tier, no client versions)"
        ),
        "got: {out}"
    );
    assert!(
        out.contains("  retrieved stream: 1 workspace without installed dependencies"),
        "singular for one: {out}"
    );
    let quiet = render_lang_status(&cov(), false);
    assert!(
        !quiet.contains("installed dependencies"),
        "zero must print nothing: {quiet}"
    );
}

#[test]
fn an_uninstalled_tree_is_reported_even_with_no_roll_call() {
    // The warm path has no roll-call. The dependency line must not vanish
    // with it, the same rule the skipped-test count follows.
    let c = Coverage {
        dependencies_uninstalled: vec![DependenciesUninstalled {
            lang: "TypeScript".into(),
            count: 1,
        }],
        ..Default::default()
    };
    let out = render_lang_status(&c, false);
    assert!(
        out.contains("TypeScript: 1 workspace without installed dependencies"),
        "got: {out:?}"
    );
}

// an earlier change. `rvl scan --blend` whose agent half did not answer is the
// deterministic half alone. Fail open (no block), but the footer may not call
// that a clean commit, same rule as an earlier change at the new seam.
#[test]
fn an_incomplete_blend_does_not_render_the_clean_verdict() {
    let cov = Coverage {
        total: 4,
        resolved: 2,
        blend_incomplete: Some("agent half unavailable: RVL_NO_AGENT=1".into()),
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(!out.contains("commit clean"), "{out}");
    assert!(out.contains("NOT A BLENDED RESULT"), "{out}");
    assert!(
        out.contains("RVL_NO_AGENT"),
        "the footer must carry the reason: {out}"
    );
    assert!(out.contains("fails open"), "{out}");
}

#[test]
fn a_complete_blend_keeps_the_clean_verdict() {
    let cov = Coverage {
        total: 4,
        resolved: 2,
        ..Default::default()
    };
    let out = render_ladder(&[], cov, None, "0.1s", false);
    assert!(out.contains("commit clean"), "{out}");
    assert!(!out.contains("NOT A BLENDED RESULT"), "{out}");
}

// --- the verdict names the gated operation ---
// The blocked line said "to commit" under the pre-push hook too, at the moment
// someone is working out why their push stopped.
#[test]
fn blocked_verdict_names_the_operation_the_hook_gates() {
    let findings = vec![f("b1", "high", "surface", 0)];
    let out = render_ladder(&findings, cov(), None, "0.1s", false);
    assert!(out.contains("1 blocking finding to commit"), "{out}");

    let push = Coverage {
        operation: GatedOperation::Push,
        ..cov()
    };
    let out = render_ladder(&findings, push, None, "0.1s", false);
    assert!(out.contains("1 blocking finding to push"), "{out}");
    assert!(!out.contains("to commit"), "{out}");
}

#[test]
fn gated_operation_follows_the_hook_name() {
    for hook in ["pre-push", "pre_push", "PRE-PUSH"] {
        assert_eq!(GatedOperation::from_hook(Some(hook)), GatedOperation::Push);
    }
    // No hook, pre-commit, and a typo all keep the commit wording: a scan at
    // a keyboard is asking "can I commit this".
    for hook in [None, Some("pre-commit"), Some("pre-psuh")] {
        assert_eq!(GatedOperation::from_hook(hook), GatedOperation::Commit);
    }
}

// --- causal factors ---

#[test]
fn ladder_detail_line_shows_the_control_factor_codes() {
    let mut with = f("cf1", "medium", "surface", 0);
    with.factors = vec!["CF-0007".into(), "CF-0021".into()];
    let out = render_ladder(&[with], cov(), None, "0.1s", false);
    assert!(
        out.contains("control RC-019 (factors CF-0007, CF-0021) \u{00b7} explain:"),
        "{out}"
    );
}

#[test]
fn ladder_detail_line_without_factors_is_unchanged() {
    let out = render_ladder(
        &[f("cf2", "medium", "surface", 0)],
        cov(),
        None,
        "0.1s",
        false,
    );
    assert!(out.contains("control RC-019 \u{00b7} explain:"), "{out}");
    assert!(!out.contains("factors"), "{out}");
}

#[test]
fn explain_lists_the_control_factor_codes() {
    let mut with = f("cf3", "medium", "surface", 0);
    with.factors = vec!["CF-0007".into(), "CF-0021".into()];
    let out = render_explain(&with, &[], false);
    assert!(out.contains("  factors: CF-0007, CF-0021\n"), "{out}");
    let out = render_explain(&f("cf4", "medium", "surface", 0), &[], false);
    assert!(!out.contains("factors"), "{out}");
}

#[test]
fn explain_prints_the_detail_a_title_counts() {
    let mut with = f("dt1", "low", "surface", 0);
    with.detail = "no owner: docs/runbooks/a.md, docs/runbooks/b.md".into();
    let out = render_explain(&with, &[], false);
    assert!(
        out.contains("  detail: no owner: docs/runbooks/a.md, docs/runbooks/b.md\n"),
        "{out}"
    );
    let out = render_explain(&f("dt2", "low", "surface", 0), &[], false);
    assert!(!out.contains("detail"), "{out}");
}

// --- judgment provenance: explain only, display only ---

fn with_provenance(seed: &str) -> Finding {
    let mut f = f(seed, "high", "surface", 0);
    f.provenance = rvl_triage::Provenance {
        source_kind: "pattern".into(),
        source_refs: vec![
            "0b5e1c2a-7d4f-4e8a-9c1b-2f3a4b5c6d7e".into(),
            "1c6f2d3b-8e5a-4f9b-8d2c-3a4b5c6d7e8f".into(),
        ],
        source_note: "unbounded client calls stall the worker pool".into(),
    };
    f
}

#[test]
fn explain_prints_the_authored_from_block_after_the_fix() {
    let out = render_explain(&with_provenance("pv1"), &[], false);
    let block = "  fix: set a Timeout or thread a ctx deadline\n  \
         authored from: pattern 0b5e1c2a-7d4f-4e8a-9c1b-2f3a4b5c6d7e, \
         1c6f2d3b-8e5a-4f9b-8d2c-3a4b5c6d7e8f\n    \
         unbounded client calls stall the worker pool\n  suppress:";
    assert!(out.contains(block), "{out}");
}

#[test]
fn absent_provenance_renders_nothing() {
    let out = render_explain(&f("pv2", "high", "surface", 0), &[], false);
    assert!(!out.contains("authored from"), "{out}");
    assert!(!out.contains("unknown"), "{out}");
    assert!(
        out.contains("  fix: set a Timeout or thread a ctx deadline\n  suppress:"),
        "the fix is followed by what always followed it: {out}"
    );
}

#[test]
fn provenance_changes_neither_the_section_nor_the_ladder() {
    let bare = f("pv3", "high", "surface", 0);
    let with = with_provenance("pv3");
    assert_eq!(classify(&bare), classify(&with));
    let ladder = |x: &Finding| render_ladder(std::slice::from_ref(x), cov(), None, "0.1s", false);
    assert_eq!(ladder(&bare), ladder(&with));
}

#[test]
fn a_last_scan_state_without_provenance_still_loads() {
    let mut v = serde_json::to_value(with_provenance("pv4")).unwrap();
    v.as_object_mut().unwrap().remove("provenance");
    let back: Finding = serde_json::from_value(v).unwrap();
    assert!(back.provenance.is_empty());
    let empty = serde_json::to_value(f("pv5", "high", "surface", 0)).unwrap();
    assert!(empty.get("provenance").is_none(), "{empty}");
}

// --- shadow severity: WOULD BLOCK repeats advisory rows, never gates ---

fn shadowed(seed: &str, sev: &str, shadow: &str) -> Finding {
    let mut f = f(seed, sev, "surface", 0);
    f.shadow_severity = shadow.into();
    f
}

/// The section a ladder lists `id` under, in print order: one entry per
/// listing, so a repeated row shows up twice.
fn sections_listing(out: &str, id: &str) -> Vec<String> {
    let mut section = String::new();
    let mut found = Vec::new();
    for line in out.lines() {
        if let Some(name) = line.strip_prefix("\u{25a0} ") {
            section = name.split(" (").next().unwrap().to_string();
        } else if line.contains(&format!("explain {id}")) {
            found.push(section.clone());
        }
    }
    found
}

fn ladder_of(findings: &[Finding]) -> String {
    render_ladder(findings, cov(), None, "0.1s", false)
}

#[test]
fn a_ladder_without_shadow_severity_renders_as_before() {
    let mut adv = f("sh0", "medium", "surface", 0);
    adv.site = "svc/relay.go:7".into();
    adv.description = "quillwire.Client.fetch has no deadline".into();
    let id = finding_id("sh0");
    let want = format!(
        "rvl 0.1s\n\n\u{25a0} ADVISORY\n  svc/relay.go:7 \u{2014} quillwire.Client.fetch has no deadline\n    \
         severity: medium  \u{00b7} 3 sites\n    control RC-019 \u{00b7} explain: rvl explain {id}\n\n"
    );
    let out = ladder_of(&[adv]);
    assert!(out.starts_with(&want), "{out}");
    assert!(!out.contains("WOULD BLOCK"), "{out}");
}

#[test]
fn a_medium_with_a_high_shadow_is_advisory_and_would_block() {
    let row = shadowed("sh1", "medium", "high");
    assert_eq!(classify(&row), Section::Advisory);
    assert!(would_block(&row));
    assert_eq!(blocking_count(std::slice::from_ref(&row)), 0);
    let out = ladder_of(&[row]);
    assert_eq!(
        sections_listing(&out, &finding_id("sh1")),
        ["ADVISORY", "WOULD BLOCK"],
        "{out}"
    );
    assert!(!out.contains("blocked"), "{out}");
    let shadowless = ladder_of(&[f("sh1", "medium", "surface", 0)]);
    let footer = |o: &str| o.lines().last().unwrap().to_string();
    assert_eq!(
        footer(&out),
        footer(&shadowless),
        "the verdict is unchanged"
    );
}

#[test]
fn a_critical_shadow_counts_as_high() {
    let f = shadowed("sh2", "medium", "critical");
    assert!(would_block(&f));
    assert_eq!(
        sections_listing(&ladder_of(&[f]), &finding_id("sh2")),
        ["ADVISORY", "WOULD BLOCK"]
    );
}

#[test]
fn a_low_or_medium_shadow_never_would_block() {
    for shadow in ["low", "medium"] {
        let f = shadowed("sh3", "medium", shadow);
        assert!(!would_block(&f), "{shadow}");
        let out = ladder_of(&[f]);
        assert!(!out.contains("WOULD BLOCK"), "{shadow}: {out}");
    }
}

#[test]
fn a_finding_that_already_blocks_is_not_listed_as_would_block() {
    let high = shadowed("sh4", "high", "critical");
    let mut elevated = shadowed("sh5", "medium", "high");
    elevated.critical_count = 2;
    for f in [high, elevated] {
        assert_eq!(classify(&f), Section::Blocking);
        assert!(!would_block(&f));
        let out = ladder_of(std::slice::from_ref(&f));
        assert_eq!(sections_listing(&out, &f.id), ["BLOCKING"], "{out}");
        assert!(!out.contains("WOULD BLOCK"), "{out}");
    }
}

#[test]
fn a_gate_exempt_or_suppressed_finding_is_not_listed_as_would_block() {
    let mut exempt = shadowed("sh6", "medium", "high");
    exempt.gate_exempt = true;
    let mut waived = shadowed("sh7", "medium", "high");
    waived.suppressed = true;
    let mut low_value = shadowed("sh8", "medium", "high");
    low_value.disposition = "low_value".into();
    for f in [exempt, waived, low_value] {
        assert!(!would_block(&f), "{}", f.id);
        assert!(!ladder_of(&[f]).contains("WOULD BLOCK"));
    }
}

#[test]
fn a_shadow_on_a_non_surface_disposition_never_would_block() {
    let mut rollup = shadowed("sh9", "medium", "high");
    rollup.disposition = "rollup".into();
    assert!(!would_block(&rollup));
}

#[test]
fn would_block_follows_advisory_and_lists_only_its_rows() {
    let rows = [
        f("shA", "high", "surface", 0),
        shadowed("shB", "medium", "high"),
        f("shC", "medium", "surface", 0),
    ];
    let out = ladder_of(&rows);
    let at = |s: &str| out.find(s).unwrap_or_else(|| panic!("{s}: {out}"));
    assert!(at("\u{25a0} ADVISORY") < at("\u{25a0} WOULD BLOCK"));
    assert!(at("\u{25a0} WOULD BLOCK") < at("\u{25a0} COVERAGE"));
    assert_eq!(sections_listing(&out, &finding_id("shC")), ["ADVISORY"]);
    assert_eq!(blocking_count(&rows), 1);
}

#[test]
fn a_computed_judgment_says_so_beside_its_severity() {
    let mut computed = f("shD", "medium", "surface", 0);
    computed.provenance.source_kind = "computed".into();
    assert!(ladder_of(&[computed]).contains("    severity: medium (computed)  \u{00b7} 3 sites\n"),);
    for kind in ["pattern", "incident", "documentation", ""] {
        let mut other = f("shE", "medium", "surface", 0);
        other.provenance.source_kind = kind.into();
        let out = ladder_of(&[other]);
        assert!(
            out.contains("    severity: medium  \u{00b7} 3 sites\n"),
            "{kind}: {out}"
        );
        assert!(!out.contains("computed"), "{kind}: {out}");
    }
}

#[test]
fn a_last_scan_state_without_shadow_severity_still_loads() {
    let mut v = serde_json::to_value(shadowed("shF", "medium", "high")).unwrap();
    assert_eq!(v["shadow_severity"], "high");
    v.as_object_mut().unwrap().remove("shadow_severity");
    let back: Finding = serde_json::from_value(v).unwrap();
    assert_eq!(back.shadow_severity, "");
    let empty = serde_json::to_value(f("shG", "medium", "surface", 0)).unwrap();
    assert!(empty.get("shadow_severity").is_none(), "{empty}");
}
