//! The time limits on the child processes a scan runs.
//!
//! Two limits, both wall-clock, both fail-OPEN like every other degraded lane:
//!
//! * the SCAN BUDGET (`--scan-budget`, `.revelara.yaml` `scanner.timeout`):
//!   the whole scan's helpers and agent calls together. A helper still running
//!   when it runs out is killed; a helper not yet started is not started.
//! * the HELPER TIMEOUT (`--helper-timeout`, `scanner.helper_timeout`): any
//!   one helper run, so one language that hangs cannot spend the budget the
//!   other languages need.
//!
//! The flag is not `--timeout`: on `rvl scan` that already names the
//! submission-mode HTTP timeout (and `RVL_SCAN_TIMEOUT`), and one flag with
//! two meanings chosen by mode is a trap.
//!
//! Beside them, `scanner.library_default_limit` is not a limit on the scan
//! but on what it accepts: the longest library default that still counts as
//! bounding a call (see [`library_default_limit`]).
//!
//! In-process lanes (config, content, structure) are not interruptible and are
//! not bounded here: they read files, they do not wait on anything.
//!
//! Under a git hook the budget bounds the whole scan, not only its helpers: a
//! step after retrieval that waits on something (an agent, a model) gets the
//! time left and does not start once it is spent, and a hook scan that ends
//! past its budget counts as cut by it, naming the step it ran over in (see
//! [`Steps`] and [`over_budget`]).

use std::path::Path;
use std::time::{Duration, Instant};

/// The default scan budget. Generous on purpose: it exists to stop a HUNG
/// scan from hanging CI, not to hurry a large repository.
pub const DEFAULT_SCAN_BUDGET: Duration = Duration::from_secs(30 * 60);

/// The default scan budget under `--hook pre-commit`: a commit must never wait
/// on a slow scan. Fail-open like the rest: a cut retrieval is reported, not
/// fatal, unless `--strict`.
pub const PRE_COMMIT_SCAN_BUDGET: Duration = Duration::from_secs(10);

/// The default scan budget under `--hook pre-push`: a push carries more change
/// than a commit, and is made less often.
pub const PRE_PUSH_SCAN_BUDGET: Duration = Duration::from_secs(120);

/// The default scan budget for a scan run under `hook`, when neither the flag
/// nor `.revelara.yaml` sets one. The hook names match `changed::Mode`.
pub fn default_scan_budget(hook: Option<&str>) -> Duration {
    match hook {
        Some(h) if h.eq_ignore_ascii_case("pre-commit") => PRE_COMMIT_SCAN_BUDGET,
        Some(h) if h.eq_ignore_ascii_case("pre-push") => PRE_PUSH_SCAN_BUDGET,
        _ => DEFAULT_SCAN_BUDGET,
    }
}

/// The default timeout for one helper run.
pub const DEFAULT_HELPER_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// The default `scanner.library_default_limit`: a library default longer
/// than this does not count as bounding a call.
pub const DEFAULT_LIBRARY_DEFAULT_LIMIT: Duration = Duration::from_secs(3600);

/// The longest library default that still bounds a call in a scan of `root`:
/// `scanner.library_default_limit` from `.revelara.yaml`, else the default.
/// `None` is no limit.
pub fn library_default_limit(root: &Path) -> Option<Duration> {
    YamlLimits::load(root)
        .library_default
        .map_or(Some(DEFAULT_LIBRARY_DEFAULT_LIMIT), |l| l.0)
}

/// One limit as given: a duration, or `0` for none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limit(pub Option<Duration>);

/// Parse a limit: bare seconds (`90`) or one unit suffix (`90s`, `15m`, `1h`).
/// `0` turns the limit off. The clap value parser for both flags.
pub fn parse_limit(s: &str) -> Result<Limit, String> {
    let s = s.trim();
    let (num, unit) = match s.char_indices().find(|(_, c)| !c.is_ascii_digit()) {
        Some((i, _)) => s.split_at(i),
        None => (s, "s"),
    };
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => {
            return Err(format!(
                "{s:?} is not a duration (e.g. 90, 90s, 15m, 1h; 0 for none)"
            ))
        }
    };
    let n: u64 = num
        .parse()
        .map_err(|_| format!("{s:?} is not a duration (e.g. 90, 90s, 15m, 1h; 0 for none)"))?;
    Ok(Limit((n > 0).then(|| Duration::from_secs(n * scale))))
}

/// A duration the way the flags spell one: `90s`, `15m`, `1h`, `1m30s`.
pub fn human(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s % 3600 / 60, s % 60) {
        (0, 0, _) if d < Duration::from_secs(1) => format!("{}ms", d.as_millis()),
        (0, 0, sec) => format!("{sec}s"),
        (0, m, 0) => format!("{m}m"),
        (0, m, sec) => format!("{m}m{sec}s"),
        (h, 0, 0) => format!("{h}h"),
        _ => format!("{s}s"),
    }
}

/// Which limit set a child's deadline. Named in the degradation it causes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    ScanBudget(Duration),
    HelperTimeout(Duration),
}

impl std::fmt::Display for Cause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Cause::ScanBudget(d) => write!(f, "the scan budget of {} (--scan-budget)", human(*d)),
            Cause::HelperTimeout(d) => {
                write!(f, "the helper timeout of {} (--helper-timeout)", human(*d))
            }
        }
    }
}

/// The limits in force for one scan, started when the scan started.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    started: Instant,
    deadline: Option<(Instant, Cause)>,
    helper_timeout: Option<Duration>,
}

impl Limits {
    /// Start the clock now.
    pub fn start(budget: Option<Duration>, helper_timeout: Option<Duration>) -> Limits {
        let started = Instant::now();
        Limits {
            started,
            deadline: budget.map(|b| (started + b, Cause::ScanBudget(b))),
            helper_timeout,
        }
    }

    /// No limit at all: replaying a stream, or a test.
    pub fn none() -> Limits {
        Limits::start(None, None)
    }

    /// Resolve both limits for a scan of `root` run under `hook` and start the
    /// clock: the flag, then `.revelara.yaml`, then the default, which for the
    /// scan budget depends on the hook.
    pub fn resolve(
        root: &Path,
        hook: Option<&str>,
        budget: Option<Limit>,
        helper_timeout: Option<Limit>,
    ) -> Limits {
        let yaml = YamlLimits::load(root);
        let pick = |flag: Option<Limit>, yaml: Option<Limit>, default| {
            flag.or(yaml).map_or(Some(default), |l| l.0)
        };
        Limits::start(
            pick(budget, yaml.budget, default_scan_budget(hook)),
            pick(helper_timeout, yaml.helper_timeout, DEFAULT_HELPER_TIMEOUT),
        )
    }

    /// The scan budget, as a degradation names it; `None` when there is none.
    pub fn budget(&self) -> Option<Cause> {
        self.deadline.map(|(_, c)| c)
    }

    /// Time left in the scan budget; `None` when there is no budget.
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline
            .map(|(d, _)| d.saturating_duration_since(Instant::now()))
    }

    /// The length of the scan budget; `None` when there is none.
    pub fn length(&self) -> Option<Duration> {
        self.budget().map(|c| match c {
            Cause::ScanBudget(d) | Cause::HelperTimeout(d) => d,
        })
    }

    /// Wall time since the clock started.
    pub fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }

    /// The scan budget, when it has already run out.
    pub fn spent(&self) -> Option<Cause> {
        self.deadline
            .filter(|(d, _)| Instant::now() >= *d)
            .map(|(_, c)| c)
    }

    /// The deadline for a child starting NOW, and the limit that sets it: the
    /// sooner of the scan deadline and the helper timeout.
    pub fn child_deadline(&self) -> Option<(Instant, Cause)> {
        let own = self
            .helper_timeout
            .map(|t| (Instant::now() + t, Cause::HelperTimeout(t)));
        match (self.deadline, own) {
            (Some(a), Some(b)) => Some(if a.0 <= b.0 { a } else { b }),
            (a, b) => a.or(b),
        }
    }
}

/// The end-of-scan rule: a hook scan whose wall time passed its budget ran
/// over it, and counts as cut by it. Outside a hook the budget bounds the
/// helpers only, so a scan that ran long is not cut by this rule.
pub fn over_budget(hook: bool, budget: Option<Duration>, elapsed: Duration) -> bool {
    hook && budget.is_some_and(|b| elapsed > b)
}

/// The steps of a scan after retrieval, timed against the scan budget, so a
/// hook scan that runs past its budget names the step it ran over in: the
/// first step to end with the budget spent.
#[derive(Debug, Clone, Copy)]
pub struct Steps {
    limits: Limits,
    hook: bool,
    ran_over: Option<&'static str>,
}

impl Steps {
    pub fn new(limits: Limits, hook: bool) -> Steps {
        Steps {
            limits,
            hook,
            ran_over: None,
        }
    }

    /// `step` has ended: a step that cannot stop part way is only timed.
    pub fn ended(&mut self, step: &'static str) {
        if self.ran_over.is_none() && self.limits.spent().is_some() {
            self.ran_over = Some(step);
        }
    }

    /// Run a step that can stop between units of work, given the time left in
    /// the scan budget (`None`: no budget). Under a hook, a budget already
    /// spent stops it before it starts: `None`, and it is named as the step
    /// that ran over. Outside a hook it always runs, as it always has.
    pub fn run_bounded<T>(
        &mut self,
        step: &'static str,
        f: impl FnOnce(Option<Duration>) -> T,
    ) -> Option<T> {
        if self.hook && self.limits.spent().is_some() {
            self.ended(step);
            return None;
        }
        let out = f(self.limits.remaining());
        self.ended(step);
        Some(out)
    }

    /// The step a hook scan ran over its budget in, when at wall time
    /// `elapsed` it has: the end-of-scan rule. `None` outside a hook.
    pub fn overran(&self, elapsed: Duration) -> Option<&'static str> {
        over_budget(self.hook, self.limits.length(), elapsed)
            .then(|| self.ran_over.unwrap_or("finishing the scan"))
    }
}

/// `scanner.timeout`, `scanner.helper_timeout` and
/// `scanner.library_default_limit` from `<root>/.revelara.yaml`.
/// The scanner crate's per-key view of that file, the pattern `base_ref.rs`
/// and `waiver.rs` follow. A value that does not parse is warned about and
/// ignored, so a typo falls back to the default rather than to no limit.
#[derive(Default)]
struct YamlLimits {
    budget: Option<Limit>,
    helper_timeout: Option<Limit>,
    library_default: Option<Limit>,
}

impl YamlLimits {
    fn load(root: &Path) -> YamlLimits {
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct File {
            scanner: Scanner,
        }
        #[derive(serde::Deserialize, Default)]
        #[serde(default)]
        struct Scanner {
            timeout: Option<serde_yaml::Value>,
            helper_timeout: Option<serde_yaml::Value>,
            library_default_limit: Option<serde_yaml::Value>,
        }
        let Ok(text) = std::fs::read_to_string(root.join(".revelara.yaml")) else {
            return YamlLimits::default();
        };
        let Ok(f) = serde_yaml::from_str::<File>(&text) else {
            return YamlLimits::default();
        };
        let read = |key: &str, v: Option<serde_yaml::Value>| {
            let text = match v? {
                serde_yaml::Value::Number(n) => n.to_string(),
                serde_yaml::Value::String(s) => s,
                other => format!("{other:?}"),
            };
            parse_limit(&text)
                .map_err(|e| {
                    eprintln!("warning: .revelara.yaml scanner.{key}: {e}; using the default")
                })
                .ok()
        };
        YamlLimits {
            budget: read("timeout", f.scanner.timeout),
            helper_timeout: read("helper_timeout", f.scanner.helper_timeout),
            library_default: read("library_default_limit", f.scanner.library_default_limit),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_is_seconds_or_one_unit_and_zero_is_none() {
        assert_eq!(parse_limit("90"), Ok(Limit(Some(Duration::from_secs(90)))));
        assert_eq!(parse_limit("90s"), Ok(Limit(Some(Duration::from_secs(90)))));
        assert_eq!(
            parse_limit("15m"),
            Ok(Limit(Some(Duration::from_secs(900))))
        );
        assert_eq!(
            parse_limit("1h"),
            Ok(Limit(Some(Duration::from_secs(3600))))
        );
        assert_eq!(parse_limit("0"), Ok(Limit(None)));
        for bad in ["", "m", "1.5m", "-3", "10d", "1m30s"] {
            assert!(parse_limit(bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn the_flag_beats_the_yaml_which_beats_the_default() {
        let dir = tempfile::tempdir().unwrap();
        let l = Limits::resolve(dir.path(), None, None, None);
        assert_eq!(l.helper_timeout, Some(DEFAULT_HELPER_TIMEOUT));
        assert!(matches!(l.deadline, Some((_, Cause::ScanBudget(d))) if d == DEFAULT_SCAN_BUDGET));

        std::fs::write(
            dir.path().join(".revelara.yaml"),
            "scanner:\n  timeout: 10m\n  helper_timeout: 0\n",
        )
        .unwrap();
        let l = Limits::resolve(dir.path(), None, None, None);
        assert_eq!(l.helper_timeout, None, "0 in the yaml turns the limit off");
        assert!(matches!(l.deadline, Some((_, Cause::ScanBudget(d))) if d.as_secs() == 600));

        let l = Limits::resolve(
            dir.path(),
            None,
            Some(Limit(Some(Duration::from_secs(5)))),
            None,
        );
        assert!(matches!(l.deadline, Some((_, Cause::ScanBudget(d))) if d.as_secs() == 5));
    }

    fn budget_of(l: &Limits) -> Option<Duration> {
        l.deadline.map(|(_, c)| match c {
            Cause::ScanBudget(d) | Cause::HelperTimeout(d) => d,
        })
    }

    #[test]
    fn a_hook_gets_a_short_default_and_a_setting_still_wins() {
        let dir = tempfile::tempdir().unwrap();
        let resolve = |hook, flag| budget_of(&Limits::resolve(dir.path(), hook, flag, None));
        assert_eq!(
            resolve(Some("pre-commit"), None),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            resolve(Some("pre-push"), None),
            Some(Duration::from_secs(120))
        );
        assert_eq!(resolve(None, None), Some(DEFAULT_SCAN_BUDGET));

        let five = Some(Limit(Some(Duration::from_secs(5))));
        for hook in [Some("pre-commit"), Some("pre-push"), None] {
            assert_eq!(
                resolve(hook, five),
                Some(Duration::from_secs(5)),
                "{hook:?}"
            );
            assert_eq!(
                resolve(hook, Some(Limit(None))),
                None,
                "{hook:?}: 0 is no limit"
            );
        }

        std::fs::write(
            dir.path().join(".revelara.yaml"),
            "scanner:\n  timeout: 10m\n",
        )
        .unwrap();
        for hook in [Some("pre-commit"), Some("pre-push"), None] {
            assert_eq!(
                resolve(hook, None),
                Some(Duration::from_secs(600)),
                "{hook:?}"
            );
            assert_eq!(
                resolve(hook, five),
                Some(Duration::from_secs(5)),
                "{hook:?}"
            );
        }
    }

    #[test]
    fn a_bad_yaml_value_falls_back_to_the_default_not_to_no_limit() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".revelara.yaml"),
            "scanner:\n  timeout: soon\n",
        )
        .unwrap();
        let l = Limits::resolve(dir.path(), None, None, None);
        assert!(matches!(l.deadline, Some((_, Cause::ScanBudget(d))) if d == DEFAULT_SCAN_BUDGET));
    }

    #[test]
    fn the_library_default_limit_is_an_hour_unless_set() {
        let dir = tempfile::tempdir().unwrap();
        let limit = |yaml: &str| {
            std::fs::write(dir.path().join(".revelara.yaml"), yaml).unwrap();
            library_default_limit(dir.path())
        };
        assert_eq!(limit("scanner: {}\n"), Some(Duration::from_secs(3600)));
        assert_eq!(limit("scanner:\n  library_default_limit: 0\n"), None);
        assert_eq!(
            limit("scanner:\n  library_default_limit: 2m\n"),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            limit("scanner:\n  library_default_limit: soon\n"),
            Some(DEFAULT_LIBRARY_DEFAULT_LIMIT)
        );
    }

    #[test]
    fn a_child_gets_the_sooner_of_the_two_limits() {
        let l = Limits::start(Some(Duration::from_secs(600)), Some(Duration::from_secs(5)));
        assert!(matches!(
            l.child_deadline(),
            Some((_, Cause::HelperTimeout(_)))
        ));
        let l = Limits::start(Some(Duration::from_secs(5)), Some(Duration::from_secs(600)));
        assert!(matches!(
            l.child_deadline(),
            Some((_, Cause::ScanBudget(_)))
        ));
        assert!(Limits::none().child_deadline().is_none());
        assert!(Limits::none().spent().is_none());
        assert!(Limits::start(Some(Duration::ZERO), None).spent().is_some());
    }

    #[test]
    fn only_a_hook_scan_past_its_budget_ran_over() {
        let ten = Some(Duration::from_secs(10));
        let late = Duration::from_secs(29);
        let early = Duration::from_secs(4);
        assert!(over_budget(true, ten, late));
        assert!(!over_budget(true, ten, early));
        assert!(
            !over_budget(false, ten, late),
            "outside a hook nothing changes"
        );
        assert!(
            !over_budget(true, None, late),
            "no budget, nothing to run over"
        );
    }

    const ONE: Duration = Duration::from_secs(1);

    /// A step after retrieval given a budget already spent does not start,
    /// and is the step the scan ran over in.
    #[test]
    fn a_step_given_a_spent_budget_stops_and_is_named() {
        let spent = Limits::start(Some(Duration::ZERO), None);
        let mut steps = Steps::new(spent, true);
        let mut started = false;
        let out = steps.run_bounded("agent adjudication", |_| started = true);
        assert!(out.is_none());
        assert!(
            !started,
            "a spent budget must stop the step before it starts"
        );
        assert_eq!(steps.overran(ONE), Some("agent adjudication"));

        // Outside a hook the step runs as it always has, and nothing is cut.
        let mut steps = Steps::new(spent, false);
        assert_eq!(
            steps.run_bounded("agent adjudication", |left| left),
            Some(Some(Duration::ZERO))
        );
        assert_eq!(steps.overran(ONE), None);
    }

    /// The first step to end with the budget spent is the one named; a step
    /// that ends inside the budget is not.
    #[test]
    fn the_step_named_is_the_first_to_end_past_the_budget() {
        let hour = Limits::start(Some(Duration::from_secs(3600)), None);
        let mut steps = Steps::new(hour, true);
        steps.ended("resolving findings");
        assert_eq!(
            steps.run_bounded("the decision model", |left| left.is_some()),
            Some(true)
        );
        assert_eq!(steps.overran(ONE), None, "inside the budget");
        assert_eq!(
            steps.overran(Duration::from_secs(3601)),
            Some("finishing the scan"),
            "past the budget after every step ended inside it"
        );

        let mut steps = Steps::new(Limits::start(Some(Duration::ZERO), None), true);
        steps.ended("resolving findings");
        steps.ended("the content lane");
        assert_eq!(steps.overran(ONE), Some("resolving findings"));
    }

    #[test]
    fn durations_print_the_way_the_flags_spell_them() {
        assert_eq!(human(Duration::from_secs(90)), "1m30s");
        assert_eq!(human(Duration::from_secs(1800)), "30m");
        assert_eq!(human(Duration::from_secs(3600)), "1h");
        assert_eq!(human(Duration::from_secs(2)), "2s");
    }
}
