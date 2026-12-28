//! G5 content-pattern retriever: language-agnostic secret detection (RC-043).
//!
//! A pure-Rust reimplementation of the gitleaks-class core (curated token-shape
//! rules + Shannon-entropy scoring + allowlist hooks), run IN-PROCESS rather
//! than as an external pinned helper. The goindex/pyindex/tsindex helper model
//! exists because language frontends need external toolchains; content-pattern
//! scanning needs none, and an external binary would re-buy the per-target
//! cross-compile packaging cost the README documents for goindex. In-tree Rust
//! also keeps the privacy stance auditable by construction for the open-source
//! release.
//!
//! PRIVACY CONTRACT (mirrors `report.rs`): the raw secret VALUE never leaves
//! the matcher. [`ContentFinding`] is structurally incapable of carrying it —
//! there is no field for the matched text, the line source, or any snippet
//! beyond a masked preview of at most the first four characters. Do NOT add
//! one. The audit tests serialize findings and packet sites built from planted
//! tokens and assert the raw token never appears.
//!
//! Findings ride the existing packet schema ([`rvl_core::Site`]) with
//! `client_type = "secret"` and `method = <rule id>`, so triage, the waiver
//! engine (`secret.<rule_id>` class rules), and rendering all apply unchanged
//! and every finding is born control-mapped to RC-043 downstream.

use regex::Regex;
use rvl_core::{ScopeClass, Site};
use std::path::Path;

/// One content finding, redacted at birth. There is deliberately NO field the
/// raw secret value could ride in (see the module PRIVACY CONTRACT).
#[derive(Debug, Clone, serde::Serialize)]
pub struct ContentFinding {
    pub rule_id: String,
    pub description: String,
    /// "high" | "medium"
    pub severity: String,
    /// Repo-relative, forward-slash path.
    pub file: String,
    pub line: u32,
    /// Shannon entropy of the matched value, bits per char.
    pub entropy: f64,
    /// Masked preview: at most the first 4 chars + an ellipsis.
    pub masked: String,
    /// What [`classify`] judged the value to be. Always an unsafe class: a
    /// safe class makes no finding, only a count in [`SafeCounts`].
    pub class: CredentialClass,
    /// The connection URL names the developer's own machine. Only the
    /// grade reads it, so it is not serialized.
    #[serde(skip)]
    pub local_host: bool,
}

/// What one candidate value is, as decided by [`classify`]. Four classes are
/// SAFE (the value is not a hardcoded credential) and three are UNSAFE (it is).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialClass {
    /// An expression, not a literal: unquoted in a language that always
    /// quotes its strings, or an unquoted dotted value.
    Reference,
    /// An environment or interpolation slot: `${X}`, `{{x}}`, `<X>`, `%s`,
    /// an environment lookup.
    Template,
    /// A documented example or marker word, or a value equal to its own key
    /// word (`password = "password"`).
    Placeholder,
    /// An env-var name, a config path, or a word phrase (see [`classify`]).
    Name,
    /// A provider token shape.
    KnownToken,
    /// A high-entropy literal in a secret-named setting.
    StrongLiteral,
    /// A weak, human-chosen literal in a secret-named setting.
    WeakLiteral,
}

impl CredentialClass {
    /// The safe classes, in the order [`SafeCounts`] reports them.
    pub const SAFE: [CredentialClass; 4] = [
        CredentialClass::Reference,
        CredentialClass::Template,
        CredentialClass::Placeholder,
        CredentialClass::Name,
    ];

    pub fn is_safe(self) -> bool {
        Self::SAFE.contains(&self)
    }

    /// The stable snake_case name, the same string serde writes.
    pub fn as_str(self) -> &'static str {
        match self {
            CredentialClass::Reference => "reference",
            CredentialClass::Template => "template",
            CredentialClass::Placeholder => "placeholder",
            CredentialClass::Name => "name",
            CredentialClass::KnownToken => "known_token",
            CredentialClass::StrongLiteral => "strong_literal",
            CredentialClass::WeakLiteral => "weak_literal",
        }
    }
}

/// Lines judged safe, per safe class. A line with a finding is never counted,
/// and a line counts once, under the class of its first safe candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct SafeCounts {
    pub reference: usize,
    pub template: usize,
    pub placeholder: usize,
    pub name: usize,
}

impl SafeCounts {
    fn add(&mut self, class: CredentialClass, n: usize) {
        match class {
            CredentialClass::Reference => self.reference += n,
            CredentialClass::Template => self.template += n,
            CredentialClass::Placeholder => self.placeholder += n,
            CredentialClass::Name => self.name += n,
            _ => {}
        }
    }

    fn merge(&mut self, other: &SafeCounts) {
        for (class, n) in other.by_class() {
            self.add(class, n);
        }
    }

    /// Every safe class with its count, in [`CredentialClass::SAFE`] order.
    pub fn by_class(&self) -> [(CredentialClass, usize); 4] {
        [
            (CredentialClass::Reference, self.reference),
            (CredentialClass::Template, self.template),
            (CredentialClass::Placeholder, self.placeholder),
            (CredentialClass::Name, self.name),
        ]
    }

    pub fn total(&self) -> usize {
        self.reference + self.template + self.placeholder + self.name
    }
}

/// One scan's result: the findings, and the lines it judged safe.
#[derive(Debug, Clone, Default)]
pub struct ContentScan {
    pub findings: Vec<ContentFinding>,
    pub safe: SafeCounts,
}

/// One detection rule: a well-known token shape, or the generic high-entropy
/// assignment pattern. `entropy_min` gates rules whose shape alone is too weak
/// (the generic rule, the AWS 40-char secret) — a match below it is dropped.
struct Rule {
    id: &'static str,
    description: &'static str,
    severity: &'static str,
    pattern: Regex,
    /// Capture group holding the secret value (0 = whole match).
    secret_group: usize,
    entropy_min: Option<f64>,
    /// A vocabulary the VALUE must match. Used by the weak-credential rule,
    /// where shape and entropy both say "uninteresting" and the words say
    /// otherwise.
    value_must_match: Option<Regex>,
    /// The unsafe class a candidate gets when [`classify`] finds no safe
    /// shape in it.
    class: CredentialClass,
    /// The generic rule runs only where no specific rule matched the line:
    /// one secret is one finding, never one per overlapping rule.
    generic: bool,
    /// The value is the password of a URL's userinfo. It is a literal
    /// wherever it stands, and its class follows its strength (see
    /// [`classify`]).
    in_url: bool,
}

/// A template or interpolation slot standing where a value would be: `${X}`,
/// `{{ x }}`, `<X>`, `%X%`, `$X`, `%s`. An alternative in the assignment
/// rules' value group, so a slot reaches [`classify`] and is counted.
const SLOT: &str =
    r"\$\{[^}\s]*\}|\{\{[^}]*\}\}|<[A-Za-z_][\w\-]*>|%[A-Za-z_]\w*%|\$[A-Za-z_]\w*|%s";

/// The curated ruleset. Shapes follow the gitleaks-class canon: provider
/// prefixes are stable public identifiers, so matching them is high-signal.
/// Stripe deliberately matches LIVE keys only — test keys in docs/fixtures are
/// the canonical false positive and carry no production exposure.
fn ruleset() -> &'static [Rule] {
    use std::sync::OnceLock;
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let re = |p: &str| Regex::new(p).expect("static rule regex");
        vec![
            Rule {
                id: "aws_access_key_id",
                description: "hardcoded AWS access key ID",
                severity: "high",
                pattern: re(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
                secret_group: 1,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "aws_secret_access_key",
                description: "hardcoded AWS secret access key",
                severity: "high",
                pattern: re(r#"(?i)\baws[\w.\-]{0,30}["']?\s*(?::=|=>|=|:)\s*["']([A-Za-z0-9/+=]{40})["']"#),
                secret_group: 1,
                entropy_min: Some(3.0),
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "github_token",
                description: "hardcoded GitHub token",
                severity: "high",
                pattern: re(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{82})\b"),
                secret_group: 1,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "gcp_api_key",
                description: "hardcoded GCP API key",
                severity: "high",
                pattern: re(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
                secret_group: 1,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "slack_token",
                description: "hardcoded Slack token",
                severity: "high",
                pattern: re(r"\b(xox[baprs]-[0-9A-Za-z\-]{10,250})\b"),
                secret_group: 1,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "stripe_secret_key",
                description: "hardcoded Stripe live secret key",
                severity: "high",
                pattern: re(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,99})\b"),
                secret_group: 1,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "private_key_pem",
                description: "private key material committed to source",
                severity: "high",
                pattern: re(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
                secret_group: 0,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::KnownToken,
                generic: false,
                in_url: false,
            },
            Rule {
                id: "generic_api_key",
                description: "high-entropy literal assigned to a secret-named variable",
                severity: "medium",
                pattern: re(&r#"(?i)\b(?:api[_\-]?key|apikey|secret|token|passwd|password|auth[_\-]?token|access[_\-]?token|client[_\-]?secret|private[_\-]?key)\b["']?\s*(?::=|=>|=|:)\s*["']([A-Za-z0-9+/_\-.=]{16,80}|{SLOT})["']"#.replace("{SLOT}", SLOT)),
                secret_group: 1,
                // Entropy is a character-distribution score, and IDENTIFIERS
                // score well on it: an env var name such as
                // `ORCHARD_LEDGER_API_KEY` can clear this floor, which is why
                // [`classify`] judges names.
                entropy_min: Some(3.5),
                value_must_match: None,
                class: CredentialClass::StrongLiteral,
                generic: true,
                in_url: false,
            },
            // WEAK AND SHIPPED BEATS STRONG AND COMMITTED. The generic rule
            // above gates on HIGH entropy, which selects for randomly-generated
            // values -- usually fixtures and examples -- and selects AGAINST
            // human-chosen defaults, which are the ones that ship and get used.
            //
            // Neither reached the entropy gate; both failed the PATTERN, for
            // three separate reasons this rule fixes:
            //   - a leading \b stopped the keyword matching inside snake_case
            //     identifiers (admin_password, db_password), which is the
            //     dominant naming convention in Python, Go, Ruby and config
            //   - "passphrase" was absent from the vocabulary
            //   - the value had to be QUOTED and >=16 chars, excluding both
            //     .ini/.env/.properties style and short weak passwords
            //
            // A weak password that ships is used: high severity, which blocks
            // in runtime code (test support stays advisory, as for every rule).
            Rule {
                id: "weak_default_credential",
                description: "weak or default credential assigned to a secret-named setting",
                severity: "high",
                // The unquoted branch exists for .ini/.env/.properties, where
                // an unquoted value IS the literal; [`classify`] judges an
                // unquoted value in a language that always quotes its strings.
                pattern: re(
                    &r#"(?i)[a-z0-9_.\-]*(?:passphrase|password|passwd|secret|api[_\-]?key|auth[_\-]?token|access[_\-]?token)\s*["']?\s*(?::=|=>|=|:)\s*["']?([A-Za-z0-9._\-]{4,80}|{SLOT})["']?\s*$"#
                        .replace("{SLOT}", SLOT),
                ),
                secret_group: 1,
                entropy_min: None,
                // Dots are allowed here so a dotted reference reaches
                // [`classify`], which judges it.
                value_must_match: Some(re(
                    r#"(?i)^(?:[a-z0-9_.\-]*(?:pass(?:word|wd|phrase)|letmein|qwerty|welcome|changeit|admin|root|default|insecure|notsecure)[a-z0-9_.\-]*|[a-z_.\-]*[0-9]{4,}[a-z0-9_.\-]*)$"#,
                )),
                class: CredentialClass::WeakLiteral,
                generic: true,
                in_url: false,
            },
            // A connection URL with its password inline:
            // `postgres://ledger:PASSWORD@db.internal/ledger`. No setting name
            // says "secret" here; the URL's own syntax does. No password
            // (`user@host`) or an empty one (`user:@host`) is no candidate.
            // Specific to one shape, yet generic in the one-secret-one-finding
            // sense: it yields to a token rule that matched the line.
            Rule {
                id: "dsn_password",
                description: "password written inline in a connection URL",
                severity: "high",
                pattern: re(
                    &r#"\b[A-Za-z][A-Za-z0-9+.\-]*://[^:@/\s"'`]*:({SLOT}|[^@/\s"'`]+)@[^\s@]"#
                        .replace("{SLOT}", SLOT),
                ),
                secret_group: 1,
                entropy_min: None,
                value_must_match: None,
                class: CredentialClass::WeakLiteral,
                generic: true,
                in_url: true,
            },
        ]
    })
}

/// Extensions whose language ALWAYS quotes its string literals. In these files
/// an unquoted right-hand side is an expression — a variable, an attribute, a
/// call — and can never be a hardcoded credential.
const QUOTED_LITERAL_LANGS: &[&str] = &[
    "rs", "py", "pyi", "go", "java", "kt", "kts", "scala", "groovy", "js", "jsx", "mjs", "cjs",
    "ts", "tsx", "svelte", "vue", "rb", "php", "cs", "swift", "dart", "c", "h", "cc", "cpp", "cxx",
    "hpp", "hh", "m", "mm", "ex", "exs", "erl", "lua", "pl", "pm",
];

/// Values equal to the secret word itself: `PASSWORD = "password"` names a
/// config KEY, it does not set a credential.
const KEY_WORDS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
];

/// Words that stand for a URL password in a format line
/// (`http://user:pass@host:port`), beside [`KEY_WORDS`].
const URL_PASSWORD_WORDS: &[&str] = &["pass", "pwd", "port", "yourpassword"];

/// Words that stand for a URL host in a format line.
const URL_HOST_WORDS: &[&str] = &["host", "hostname", "server"];

/// Hosts that are the developer's own machine.
const LOCAL_HOSTS: &[&str] = &["localhost", "127.0.0.1", "[::1]", "0.0.0.0"];

/// The host and port written after a URL's `@` at byte `at` of `line`. The
/// port is whatever stands after the host's colon, a number or a word.
fn url_host(line: &str, at: usize) -> (&str, &str) {
    let rest = &line[at..];
    let end_of = |s: &str| {
        s.find(|c: char| c.is_whitespace() || "/?#\"'`,;)]".contains(c))
            .unwrap_or(s.len())
    };
    let host_len = if rest.starts_with('[') {
        rest.find(']').map_or(rest.len(), |i| i + 1)
    } else {
        end_of(rest).min(rest.find(':').unwrap_or(rest.len()))
    };
    let (host, after) = rest.split_at(host_len);
    let port = after.strip_prefix(':').map_or("", |p| &p[..end_of(p)]);
    (host, port)
}

/// Whether a URL password candidate is a format line's stand-in, not a
/// credential: a stand-in password, host or port word. A URL holds only
/// ASCII (RFC 3986) and a real password writes any other character
/// percent-encoded, so raw non-ASCII text there is a translated stand-in.
fn url_placeholder(value: &str, line: &str, span_end: usize) -> bool {
    let lower = value.to_ascii_lowercase();
    if URL_PASSWORD_WORDS.contains(&lower.as_str())
        || value.chars().all(|c| c == '*')
        || !value.is_ascii()
    {
        return true;
    }
    let (host, port) = url_host(line, span_end + 1);
    URL_HOST_WORDS.iter().any(|w| host.eq_ignore_ascii_case(w)) || port.eq_ignore_ascii_case("port")
}

/// Whether the URL password at `span_end` belongs to a URL on the local
/// machine.
fn url_is_local(line: &str, span_end: usize) -> bool {
    let (host, _) = url_host(line, span_end + 1);
    LOCAL_HOSTS.iter().any(|h| host.eq_ignore_ascii_case(h))
}

/// The shapes [`classify`] reads, compiled once.
struct Shapes {
    /// Documentation and marker words, read on the value and the whole line:
    /// AWS's documented `...EXAMPLE` key must never flag whichever rule
    /// caught it.
    markers: Regex,
    /// An environment lookup written as a dotted value: `process.env.X`.
    env_lookup: Regex,
    /// SCREAMING_SNAKE_CASE with at least one underscore: an env var name.
    env_name: Regex,
    /// A dotted path of lowercase identifier segments: a config path.
    config_path: Regex,
    /// Two or more purely ALPHABETIC tokens joined by `.`/`_`/`-`, with no
    /// digit anywhere: a name or a natural-language phrase.
    phrase: Regex,
}

fn shapes() -> &'static Shapes {
    use std::sync::OnceLock;
    static SHAPES: OnceLock<Shapes> = OnceLock::new();
    SHAPES.get_or_init(|| {
        let re = |p: &str| Regex::new(p).expect("static shape regex");
        Shapes {
            markers: re(
                r"(?i)example|placeholder|change[_\-]?me|dummy|sample|fake|deadbeef|your[_\-]|xxxx|\*\*\*",
            ),
            env_lookup: re(r"^(?:process\.env|import\.meta\.env|ENV|env)\."),
            env_name: re(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$"),
            config_path: re(
                r"^[a-z][a-z0-9]*(?:[_\-][a-z0-9]+)*(?:\.[a-z][a-z0-9]*(?:[_\-][a-z0-9]+)*)+$",
            ),
            phrase: re(r"^[A-Za-z]+(?:[._\-][A-Za-z]+)+$"),
        }
    })
}

/// Decide what one candidate is. Every rule's match goes through here and is
/// judged by the same shapes, in this order; only the gate that says whether a
/// value is credential-shaped at all (the entropy floor, the weak vocabulary)
/// stays the rule's own. `None` means the value failed that gate: no candidate.
///
/// The safe shapes:
///
///   - TEMPLATE: an env or interpolation slot (see [`SLOT`]) or an environment
///     lookup. Decided before the gate: a slot holds no literal to judge.
///   - PLACEHOLDER: a marker word on the value or the line, or a value equal
///     to its own key word.
///   - REFERENCE: an expression, not a literal. Unquoted in a language that
///     always quotes its strings (`member.password = incoming_password`), or an
///     unquoted dotted value (`password = member.credentials.password`).
///     The unquoted branch of the weak rule exists for .ini/.env/.properties,
///     where an unquoted value IS the literal.
///   - NAME: an env var name (`ORCHARD_LEDGER_API_KEY`), a config path
///     (`ledger.api_key`), or a word phrase (`current-password`). Entropy
///     scores character distribution, so it cannot tell these from tokens: an
///     env var name can score above the entropy floor. Each shape needs a
///     SEPARATOR, so a single opaque run (base64, hex, a provider token) is
///     never a name. A word phrase is a name only for a rule with no
///     vocabulary: where the rule's own words matched it
///     (`orchard-ledger-passphrase-for-dev`), the phrase is the weak password.
///
/// A provider token shape is a literal wherever it stands: no expression or
/// name looks like one, so only a template or placeholder overrides it.
fn classify(
    rule: &Rule,
    line: &str,
    span: std::ops::Range<usize>,
    rel_path: &str,
) -> Option<CredentialClass> {
    let shapes = shapes();
    let value = &line[span.clone()];

    if value.contains("${")
        || (value.starts_with("{{") && value.ends_with("}}"))
        || (value.starts_with('<') && value.ends_with('>'))
        || value.starts_with('%')
        || value.starts_with('$')
        || shapes.env_lookup.is_match(value)
    {
        return Some(CredentialClass::Template);
    }

    if rule
        .entropy_min
        .is_some_and(|min| shannon_entropy(value) < min)
    {
        return None;
    }
    if rule
        .value_must_match
        .as_ref()
        .is_some_and(|vocab| !vocab.is_match(value))
    {
        return None;
    }

    if shapes.markers.is_match(value)
        || shapes.markers.is_match(line)
        || KEY_WORDS.contains(&value.to_ascii_lowercase().as_str())
    {
        return Some(CredentialClass::Placeholder);
    }

    if rule.class == CredentialClass::KnownToken {
        return Some(CredentialClass::KnownToken);
    }

    // A URL's password is never an expression or a name, so neither shape
    // applies. Strong means what the high-entropy rule asks of a value: its
    // entropy floor and its shortest length.
    if rule.in_url {
        if url_placeholder(value, line, span.end) {
            return Some(CredentialClass::Placeholder);
        }
        let strong = value.chars().count() >= 16 && shannon_entropy(value) >= 3.5;
        return Some(if strong {
            CredentialClass::StrongLiteral
        } else {
            CredentialClass::WeakLiteral
        });
    }

    let quoted = matches!(
        (
            line[..span.start].chars().next_back(),
            line[span.end..].chars().next()
        ),
        (Some('"'), Some('"')) | (Some('\''), Some('\''))
    );
    let always_quotes = Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| QUOTED_LITERAL_LANGS.contains(&e.to_ascii_lowercase().as_str()));
    if !quoted && (always_quotes || value.contains('.')) {
        return Some(CredentialClass::Reference);
    }

    if shapes.env_name.is_match(value)
        || shapes.config_path.is_match(value)
        || (rule.value_must_match.is_none() && shapes.phrase.is_match(value))
    {
        return Some(CredentialClass::Name);
    }

    Some(rule.class)
}

/// Inline allow pragma. `rvl:allow` is the canonical form, chosen ahead of the
/// rename of the scanner binary from `rvlscan` to `rvl`; it lives in users'
/// source, so accepting it now means fewer files to migrate later. The older
/// `rvlscan:allow` stays honored so existing suppressions keep working, and
/// `gitleaks:allow` so a repo migrating from gitleaks keeps its suppressions.
fn inline_allow(line: &str) -> bool {
    line.contains("rvl:allow") || line.contains("rvlscan:allow") || line.contains("gitleaks:allow")
}

/// Shannon entropy of `s` in bits per character.
///
/// The terms are summed in character order. Float addition is not
/// associative, so a `HashMap`, whose order is seeded per process, could put a
/// value one rounding step either side of a threshold on two runs of one tree.
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = std::collections::BTreeMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
    }
    let n = s.chars().count() as f64;
    -counts
        .values()
        .map(|&c| {
            let p = c as f64 / n;
            p * p.log2()
        })
        .sum::<f64>()
}

/// Masked preview: at most the first 4 chars + an ellipsis. Enough to see
/// WHICH kind of token was caught (provider prefixes are public identifiers),
/// never enough to reconstruct it: a short value shows at most half of itself.
fn mask(secret: &str) -> String {
    let shown = (secret.chars().count() / 2).min(4);
    let prefix: String = secret.chars().take(shown).collect();
    format!("{prefix}\u{2026}")
}

/// Scan one file's text content. `rel_path` is the repo-relative path used in
/// findings. Line-oriented: token shapes and assignments are single-line
/// constructs (a PEM body spans lines, but its HEADER — all we match — never
/// does).
pub fn scan_bytes(rel_path: &str, content: &str) -> ContentScan {
    let mut out = ContentScan::default();
    for (idx, line) in content.lines().enumerate() {
        if inline_allow(line) {
            continue;
        }
        let mut specific_hit = false;
        let mut line_hit = false;
        let mut first_safe = None;
        for pass_generic in [false, true] {
            for rule in ruleset().iter().filter(|r| r.generic == pass_generic) {
                // One secret is one finding: the generic rule yields to any
                // specific rule that already matched this line.
                if rule.generic && specific_hit {
                    continue;
                }
                for caps in rule.pattern.captures_iter(line) {
                    let Some(m) = caps.get(rule.secret_group) else {
                        continue;
                    };
                    let Some(class) = classify(rule, line, m.range(), rel_path) else {
                        continue;
                    };
                    if class.is_safe() {
                        first_safe.get_or_insert(class);
                        continue;
                    }
                    if !rule.generic {
                        specific_hit = true;
                    }
                    line_hit = true;
                    let value = m.as_str();
                    out.findings.push(ContentFinding {
                        rule_id: rule.id.to_string(),
                        description: rule.description.to_string(),
                        severity: rule.severity.to_string(),
                        file: rel_path.to_string(),
                        line: (idx + 1) as u32,
                        entropy: shannon_entropy(value),
                        masked: mask(value),
                        class,
                        local_host: rule.in_url && url_is_local(line, m.end()),
                    });
                }
            }
        }
        if let (false, Some(class)) = (line_hit, first_safe) {
            out.safe.add(class, 1);
        }
    }
    out
}

/// Machine-generated dependency lockfiles: hashes in them are checksums, not
/// credentials, and they are the classic entropy-rule false positive.
const SKIP_FILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "go.sum",
    "poetry.lock",
    "Pipfile.lock",
    "composer.lock",
    "Gemfile.lock",
];

/// Extensions that are binary or otherwise unscannable content.
const SKIP_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "ico", "svg", "pdf", "zip", "gz", "tgz", "tar", "bz2",
    "xz", "7z", "jar", "war", "class", "so", "dylib", "dll", "exe", "bin", "dat", "woff", "woff2",
    "ttf", "otf", "eot", "mp3", "mp4", "mov", "avi", "wasm", "pyc", "o", "a", "rlib", "map",
];

/// Files over this size are skipped: token shapes live in source and config,
/// not in megabyte blobs, and the cap keeps the hook-path scan cheap.
const MAX_FILE_BYTES: u64 = 1_048_576;

/// Whether this path should be content-scanned at all.
fn scannable(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if SKIP_FILES.contains(&name) {
        return false;
    }
    // Minified assets: generated, huge lines, classic FP source.
    if name.ends_with(".min.js") || name.ends_with(".min.css") {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if SKIP_EXTS.contains(&ext.to_ascii_lowercase().as_str()) {
            return false;
        }
    }
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.len() > MAX_FILE_BYTES {
            return false;
        }
    }
    true
}

/// A NUL byte in the head of the file marks it binary (the git heuristic).
fn looks_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8192).any(|&b| b == 0)
}

/// Walk `root` and scan every non-binary, non-vendored, non-lockfile text
/// file. Findings carry repo-relative forward-slash paths and are sorted
/// (file, line, rule) so output is deterministic; the safe counts are sums,
/// so they are too.
pub fn scan_root(root: &Path) -> ContentScan {
    // The shared walk honors .gitignore: a full-tree secret scan was
    // blocking commits on gitignored .env / debug material, which git never
    // commits, a false gate that reads as a scary leak on the first run.
    scan_paths(root, rvl_core::walk::files(root))
}

/// Scan only `files`, repo-relative forward-slash paths under `root`, with
/// the rules [`scan_root`] applies to each: a listed file the full walk would
/// pass over (gitignored, under a skipped directory, deleted) is passed over
/// here too. The walk descends only into directories that hold a listed file,
/// and no other file is read.
pub fn scan_files<S: AsRef<str>>(root: &Path, files: &[S]) -> ContentScan {
    scan_paths(root, listed_paths(root, files))
}

/// The files of the walk of `root` that `files` names, found without
/// descending into a directory that holds none of them.
fn listed_paths<S: AsRef<str>>(root: &Path, files: &[S]) -> Vec<std::path::PathBuf> {
    let wanted: std::collections::BTreeSet<&str> = files.iter().map(AsRef::as_ref).collect();
    let dirs: std::collections::BTreeSet<String> = wanted
        .iter()
        .flat_map(|f| f.match_indices('/').map(|(i, _)| f[..i].to_string()))
        .collect();
    let base = root.to_path_buf();
    rvl_core::walk::walker(root)
        .prune(move |d| !dirs.contains(&rel_path(&base, d)))
        .files()
        .filter(|p| wanted.contains(rel_path(root, p).as_str()))
        .collect()
}

/// `path` relative to `root`, with forward slashes.
fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// The per-file half of [`scan_root`] and [`scan_files`]: scan each walked
/// path that is scannable text, then sort.
fn scan_paths(root: &Path, paths: impl IntoIterator<Item = std::path::PathBuf>) -> ContentScan {
    let mut out = ContentScan::default();
    for path in paths {
        let path = path.as_path();
        if !scannable(path) {
            continue;
        }
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        if looks_binary(&bytes) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        let scan = scan_bytes(&rel_path(root, path), &text);
        out.findings.extend(scan.findings);
        out.safe.merge(&scan.safe);
    }
    out.findings.sort_by(|a, b| {
        (a.file.as_str(), a.line, a.rule_id.as_str()).cmp(&(
            b.file.as_str(),
            b.line,
            b.rule_id.as_str(),
        ))
    });
    out
}

/// Convert findings to packet-schema sites: `client_type` "secret", `method`
/// the rule id, `snippet` the masked preview ONLY. Everything else stays at
/// its zero value — a content site must never carry source (see the module
/// PRIVACY CONTRACT).
///
/// A finding under an example, sample, docs or demo directory is filed as
/// test support, whatever the path rules say: a weak or generic literal there
/// is one a tutorial writes on purpose, so it is advisory like a test
/// fixture's. A provider token keeps the grade it has outside them: those
/// directories are the ones published and copied, so a live key there leaks
/// furthest.
pub fn to_sites(findings: &[ContentFinding], snapshot_id: &str) -> Vec<Site> {
    findings
        .iter()
        .map(|f| Site {
            snapshot_id: snapshot_id.to_string(),
            file_path: f.file.clone(),
            line_number: f.line,
            method: f.rule_id.clone(),
            client_type: "secret".to_string(),
            snippet: f.masked.clone(),
            lang: "content".to_string(),
            scope_override: support_dir_scope(f),
            ..Default::default()
        })
        .collect()
}

/// The scope a finding under a [`SUPPORT_DIRS`] directory takes; `None`
/// outside them leaves the path rules to decide. A provider token is graded
/// as if those directories were not on its path, so a token in test code
/// under `docs/` is still test support and one in plain `docs/` is not.
///
/// Two findings are test support wherever they are: a weak literal in a
/// documentation file, which a guide writes on purpose, and a connection URL
/// to the developer's own machine, which no deployment reaches.
fn support_dir_scope(f: &ContentFinding) -> Option<ScopeClass> {
    if f.local_host || (f.class == CredentialClass::WeakLiteral && is_doc_file(&f.file)) {
        return Some(ScopeClass::TestSupport);
    }
    if !in_support_dir(&f.file) {
        return None;
    }
    if f.class != CredentialClass::KnownToken {
        return Some(ScopeClass::TestSupport);
    }
    let (dirs, name) = f.file.rsplit_once(['/', '\\']).unwrap_or(("", &f.file));
    let mut kept: Vec<&str> = dirs
        .split(['/', '\\'])
        .filter(|seg| !SUPPORT_DIRS.iter().any(|d| seg.eq_ignore_ascii_case(d)))
        .collect();
    kept.push(name);
    Some(rvl_core::scope_of(&kept.join("/")))
}

/// Directory names whose contents are demonstration material, not deployed
/// code. Content lane only: the call-site lanes keep `rvl_core::scope_of`.
const SUPPORT_DIRS: &[&str] = &[
    "examples", "example", "samples", "sample", "docs", "doc", "demo", "demos", "golden", "goldens",
];

/// Extensions of documentation text: prose, not configuration or code.
const DOC_EXTS: &[&str] = &["md", "mdx", "rst", "adoc"];

fn is_doc_file(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| DOC_EXTS.contains(&e.to_ascii_lowercase().as_str()))
}

/// Whether any directory of the repo-relative `path` is a [`SUPPORT_DIRS`]
/// name. Whole segments, case-insensitive: `docs/` counts, `docstring.py` and
/// `my-examples/` do not. The file name itself is not a directory.
fn in_support_dir(path: &str) -> bool {
    let mut segments: Vec<&str> = path.split(['/', '\\']).collect();
    segments.pop();
    segments
        .iter()
        .any(|seg| SUPPORT_DIRS.iter().any(|d| seg.eq_ignore_ascii_case(d)))
}

#[cfg(test)]
mod support_dir_tests {
    use super::*;

    #[test]
    fn support_directories_match_whole_segments_at_any_depth() {
        for path in [
            "examples/config.yaml",
            "Example/settings.toml",
            "pkg/samples/app.env",
            "sample/app.py",
            "DOCS/setup.md",
            "lib/doc/howto.txt",
            "demo/app.py",
            "web/Demos/seed.json",
        ] {
            assert!(in_support_dir(path), "{path} sits in a support directory");
        }
        for path in [
            "src/config.yaml",
            "app/docstring_utils.py",
            "my-examples/config.yaml",
            "demo_app/settings.py",
            "docs",
            "src/examples.py",
        ] {
            assert!(
                !in_support_dir(path),
                "{path} is not in a support directory"
            );
        }
    }
}

#[cfg(test)]
mod support_dir_grade_tests {
    use super::*;

    /// The scope override a single-line file gets: None keeps the path rules'.
    fn scopes(path: &str, line: &str) -> Vec<Option<ScopeClass>> {
        to_sites(&scan_bytes(path, line).findings, "snap")
            .into_iter()
            .map(|s| s.scope_override)
            .collect()
    }

    #[test]
    fn a_provider_token_under_docs_keeps_its_grade() {
        // Invented token, split so no token-shaped literal sits in the source.
        let key = concat!("gh", "p_", "Vk3Rn8Qw2Lz5Tx9Jm4Hb7Pc1Ds6Fy0GaUeWo");
        let line = format!("lanternfield_token: \"{key}\"\n");
        assert_eq!(
            scopes("docs/setup.md", &line),
            vec![Some(ScopeClass::Runtime)]
        );
        assert_eq!(
            scopes("pkg/examples/app.yaml", &line),
            vec![Some(ScopeClass::Runtime)]
        );
        // Test code keeps its grade, whatever directory it sits under.
        assert_eq!(
            scopes("tests/docs/setup.md", &line),
            vec![Some(ScopeClass::TestSupport)]
        );
    }

    #[test]
    fn a_marked_example_key_under_docs_stays_a_placeholder() {
        let key = concat!("AK", "IA", "QX7ZT3MW9", "EXAMPLE");
        let scan = scan_bytes("docs/setup.md", &format!("key_id: {key}\n"));
        assert!(scan.findings.is_empty(), "{:?}", scan.findings);
        assert_eq!(scan.safe.placeholder, 1);
    }

    #[test]
    fn a_weak_literal_under_docs_stays_advisory() {
        let line = "THISTLEDOWN_DB_PASSWORD = \"Thistle20221104\"\n";
        assert_eq!(
            scopes("docs/app.py", line),
            vec![Some(ScopeClass::TestSupport)]
        );
        assert_eq!(scopes("app/settings.py", line), vec![None]);
    }
}

#[cfg(test)]
mod allow_token_tests {
    use super::*;

    #[test]
    fn all_three_allow_tokens_suppress_a_secret_on_the_line() {
        // Fake tokens in this file are split with concat! so the literal in the
        // source matches no secret scanner (this repository runs semgrep and
        // trivy); the compiled string is the whole token.
        let key = concat!("gh", "p_0123456789abcdefghijklmnopqrstuvwxyz");
        for token in ["rvl:allow", "rvlscan:allow", "gitleaks:allow"] {
            let line = format!("token: {key}  # {token} accepted, not a real secret");
            assert!(
                scan_bytes("config.yaml", &line).findings.is_empty(),
                "`{token}` on the line must suppress the finding"
            );
        }
        // Without a marker, the same line still fires.
        assert!(
            !scan_bytes("config.yaml", &format!("token: {key}\n"))
                .findings
                .is_empty(),
            "an unmarked secret must still fire"
        );
    }
}

#[cfg(test)]
mod gitignore_tests {
    use super::*;
    use std::fs;

    #[test]
    fn scan_root_skips_gitignored_files() {
        // a full-tree scan was blocking on .env / debug secrets that
        // git deliberately ignores. scan_root must honor .gitignore so a
        // gitignored secret is not a false gate, while a TRACKED secret still
        // fires.
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join(".git")).unwrap(); // marks a repo so ignores apply
        fs::write(root.join(".gitignore"), ".env\ndebug/\n").unwrap();

        // A gitignored secrets file — must be SKIPPED.
        fs::write(
            root.join(".env"),
            concat!(
                "GITHUB_TOKEN=gh",
                "p_0123456789abcdefghijklmnopqrstuvwxyz\n"
            ),
        )
        .unwrap();
        fs::create_dir(root.join("debug")).unwrap();
        fs::write(
            root.join("debug/notes.txt"),
            concat!("sk", "_live_0123456789abcdefghij\n"),
        )
        .unwrap();

        // A tracked config with a secret — must STILL fire.
        fs::write(
            root.join("config.yaml"),
            concat!(
                "github_token: gh",
                "p_zyxwvutsrqponmlkjihgfedcba9876543210\n"
            ),
        )
        .unwrap();

        let findings = scan_root(root).findings;
        let files: Vec<&str> = findings.iter().map(|f| f.file.as_str()).collect();
        assert!(
            files.iter().any(|f| f.contains("config.yaml")),
            "tracked secret must fire: {files:?}"
        );
        assert!(
            !files.iter().any(|f| f.contains(".env")),
            ".env is gitignored, must be skipped: {files:?}"
        );
        assert!(
            !files.iter().any(|f| f.contains("debug/")),
            "debug/ is gitignored, must be skipped: {files:?}"
        );
    }

    #[test]
    fn scan_root_still_scans_non_ignored_dotdirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir(root.join(".git")).unwrap();
        fs::write(root.join(".gitignore"), "node_modules/\n").unwrap();
        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::write(
            root.join(".github/workflows/ci.yml"),
            concat!(
                "env:\n  TOKEN: gh",
                "p_abcdefghijklmnopqrstuvwxyz0123456789\n"
            ),
        )
        .unwrap();
        let findings = scan_root(root).findings;
        assert!(
            findings
                .iter()
                .any(|f| f.file.contains(".github/workflows/ci.yml")),
            "a secret in a non-ignored dotdir must still fire: {:?}",
            findings.iter().map(|f| &f.file).collect::<Vec<_>>()
        );
    }

    /// A tree of three files, two holding a credential-shaped line.
    fn three_file_tree(root: &Path) {
        fs::create_dir(root.join(".git")).unwrap();
        fs::create_dir(root.join("app")).unwrap();
        fs::write(
            root.join("app/settings.yaml"),
            concat!(
                "api_token: gh",
                "p_Hx4Tq9Wm2Zr7Kc5Nv8Bp3Ld6Fs1Yg0Ja4Ue7Ko\n"
            ),
        )
        .unwrap();
        fs::write(
            root.join("worker.env"),
            concat!(
                "WORKER_TOKEN=gh",
                "p_Rb8Mz3Qw6Xt1Vn9Lc4Gd7Hk2Pj5Sy0Fa3Ei8Wu\n"
            ),
        )
        .unwrap();
        fs::write(root.join("app/readme.txt"), "nothing to see\n").unwrap();
    }

    #[test]
    fn scan_files_gives_the_listed_files_findings_only() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        three_file_tree(root);

        let listed = scan_files(root, &["app/settings.yaml"]);
        assert!(!listed.findings.is_empty(), "the listed secret must fire");
        let full = scan_root(root).findings;
        assert!(full.iter().any(|f| f.file == "worker.env"), "{full:?}");
        let expected: Vec<_> = full
            .into_iter()
            .filter(|f| f.file == "app/settings.yaml")
            .collect();
        assert_eq!(
            serde_json::to_value(&listed.findings).unwrap(),
            serde_json::to_value(&expected).unwrap(),
            "the listed file's findings equal its findings from the full walk"
        );
    }

    #[test]
    fn scan_files_passes_over_what_scan_root_passes_over() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        three_file_tree(root);
        let secret = concat!("token: gh", "p_Cy5Gn1Tz8Lw3Qk6Vr9Md2Xs4Bh7Pf0Ju5Ae1Ri\n");
        fs::write(root.join(".gitignore"), "local.yaml\n").unwrap();
        fs::write(root.join("local.yaml"), secret).unwrap();
        fs::write(root.join("blob.txt"), format!("\0{secret}")).unwrap();
        fs::write(root.join("package-lock.json"), secret).unwrap();
        fs::create_dir(root.join("node_modules")).unwrap();
        fs::write(root.join("node_modules/dep.yaml"), secret).unwrap();

        let listed = [
            "local.yaml",
            "blob.txt",
            "package-lock.json",
            "node_modules/dep.yaml",
            "gone/deleted.yaml",
        ];
        let full: Vec<String> = scan_root(root)
            .findings
            .into_iter()
            .map(|f| f.file)
            .collect();
        for f in listed {
            assert!(!full.iter().any(|g| g == f), "scan_root reports {f}");
        }
        let got = scan_files(root, &listed).findings;
        assert!(got.is_empty(), "no finding for a skipped path: {got:?}");
        // The same line in a file the walk keeps does fire.
        fs::write(root.join("kept.yaml"), secret).unwrap();
        assert!(!scan_files(root, &["kept.yaml"]).findings.is_empty());
    }

    #[test]
    fn scan_files_reads_no_file_outside_the_list() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        three_file_tree(root);
        fs::create_dir_all(root.join("app/nested")).unwrap();
        fs::write(root.join("app/nested/other.yaml"), "x: 1\n").unwrap();
        let read: Vec<String> = listed_paths(root, &["app/settings.yaml"])
            .iter()
            .map(|p| rel_path(root, p))
            .collect();
        assert_eq!(read, ["app/settings.yaml"]);
    }
}
