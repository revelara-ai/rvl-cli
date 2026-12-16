//! G5 content-pattern retriever tests.
//!
//! Every planted token below is FAKE and assembled by string concatenation so
//! no token-shaped literal ever sits whole in this source file (keeps secret
//! scanners, including this one, from flagging the fixture source itself).

use rvl_content::{scan_bytes, scan_root, shannon_entropy, to_sites, CredentialClass, SafeCounts};

// --- fake token constructors (shape-valid, never real) ---

fn aws_key() -> String {
    ["AK", "IA", "Q3RS7T9U", "V2WX4YZA"].concat() // AKIA + 16 [0-9A-Z]
}

fn github_token() -> String {
    ["ghp", "_", "AbCd1234EfGh5678IjKl9012MnOp3456QrSt"].concat() // ghp_ + 36
}

fn gcp_key() -> String {
    ["AI", "za", "SyDx4Q9mPzW7vK2nR5tY8uB3cE6fH1jL0aG"].concat() // AIza + 35
}

fn slack_token() -> String {
    [
        "xox",
        "b-",
        "123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
    ]
    .concat()
}

fn stripe_key() -> String {
    ["sk", "_live_", "4eC39HqLyjWDarjtT1zdp7dc"].concat()
}

fn pem_header() -> String {
    ["-----BEGIN RSA ", "PRIVATE KEY-----"].concat()
}

fn aws_secret() -> String {
    // 40 base64-ish chars, decent entropy, not a real credential.
    ["dGhpc0lzTm90QVJlYWxLZXlC", "dXRJdEhhc0VudHJv"].concat()
}

fn generic_secret() -> String {
    ["hF9mQ2xLp7", "Rt4KvN8sYw"].concat() // 20 mixed chars
}

fn rule_ids(findings: &[rvl_content::ContentFinding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

// --- detection per rule family ---

#[test]
fn detects_each_token_family() {
    let content = format!(
        "aws = \"{}\"\n\
         gh = \"{}\"\n\
         gcp = \"{}\"\n\
         slack = \"{}\"\n\
         stripe = \"{}\"\n\
         {}\n\
         aws_secret_access_key = \"{}\"\n",
        aws_key(),
        github_token(),
        gcp_key(),
        slack_token(),
        stripe_key(),
        pem_header(),
        aws_secret(),
    );
    let found = scan_bytes("app/config.py", &content).findings;
    let ids = rule_ids(&found);
    for want in [
        "aws_access_key_id",
        "github_token",
        "gcp_api_key",
        "slack_token",
        "stripe_secret_key",
        "private_key_pem",
        "aws_secret_access_key",
    ] {
        assert!(ids.contains(&want), "missing rule {want} in {ids:?}");
    }
    // Well-known token shapes are high severity; line numbers are 1-based.
    let aws = found
        .iter()
        .find(|f| f.rule_id == "aws_access_key_id")
        .unwrap();
    assert_eq!(aws.severity, "high");
    assert_eq!(aws.line, 1);
    assert_eq!(aws.file, "app/config.py");
    let pem = found
        .iter()
        .find(|f| f.rule_id == "private_key_pem")
        .unwrap();
    assert_eq!(pem.line, 6);
}

#[test]
fn generic_assignment_needs_entropy() {
    // High-entropy literal assigned to a secret-named variable: flagged, medium.
    let hot = format!("api_key = \"{}\"\n", generic_secret());
    let found = scan_bytes("cfg.go", &hot).findings;
    assert_eq!(rule_ids(&found), vec!["generic_api_key"], "{found:?}");
    assert_eq!(found[0].severity, "medium");
    assert!(found[0].entropy >= 3.5, "entropy {}", found[0].entropy);

    // Low-entropy value with the same shape: not a finding.
    let cold = "api_key = \"aaaaaaaaaaaaaaaaaaaa\"\n";
    assert!(scan_bytes("cfg.go", cold).findings.is_empty());

    // A non-secret-named variable never triggers the generic rule.
    let named = format!("greeting = \"{}\"\n", generic_secret());
    assert!(scan_bytes("cfg.go", &named).findings.is_empty());
}

#[test]
fn shannon_entropy_known_values() {
    assert_eq!(shannon_entropy(""), 0.0);
    assert_eq!(shannon_entropy("aaaa"), 0.0);
    // Four distinct equiprobable symbols = 2 bits/char.
    assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-9);
    assert!(shannon_entropy(&generic_secret()) > 3.5);
}

/// The entropy of a value is one number, to the bit: a threshold decision on
/// it cannot change between two scans of one tree. A reordering of the same
/// characters has the same counts, so it must give the same bits too.
#[test]
fn shannon_entropy_is_the_same_bits_for_the_same_counts() {
    let s = generic_secret();
    let reversed: String = s.chars().rev().collect();
    let first = shannon_entropy(&s).to_bits();
    for _ in 0..32 {
        assert_eq!(shannon_entropy(&s).to_bits(), first);
    }
    assert_eq!(shannon_entropy(&reversed).to_bits(), first);
}

// --- redaction: the raw secret must never appear anywhere ---

#[test]
fn redaction_never_carries_the_secret() {
    let content = format!(
        "aws = \"{}\"\napi_key = \"{}\"\n",
        aws_key(),
        generic_secret()
    );
    let found = scan_bytes("a.py", &content).findings;
    assert_eq!(found.len(), 2);

    let serialized = serde_json::to_string(&found).unwrap();
    assert!(
        !serialized.contains(&aws_key()) && !serialized.contains(&generic_secret()),
        "raw secret leaked into serialized findings"
    );

    let sites = to_sites(&found, "snap");
    let sites_json = serde_json::to_string(&sites).unwrap();
    assert!(
        !sites_json.contains(&aws_key()) && !sites_json.contains(&generic_secret()),
        "raw secret leaked into packet sites"
    );

    // Masked preview: at most first 4 chars + ellipsis.
    let aws = found
        .iter()
        .find(|f| f.rule_id == "aws_access_key_id")
        .unwrap();
    assert_eq!(aws.masked, "AKIA\u{2026}");
}

// --- packet schema shape ---

#[test]
fn sites_ride_the_packet_schema_control_shape() {
    let content = format!("gh = \"{}\"\n", github_token());
    let found = scan_bytes("internal/cfg.go", &content).findings;
    let sites = to_sites(&found, "snap-1");
    assert_eq!(sites.len(), 1);
    let s = &sites[0];
    assert_eq!(s.client_type, "secret");
    assert_eq!(s.method, "github_token");
    assert_eq!(s.file_path, "internal/cfg.go");
    assert_eq!(s.line_number, 1);
    assert_eq!(s.lang, "content");
    assert_eq!(s.snapshot_id, "snap-1");
    assert_eq!(s.snippet, found[0].masked);
    assert!(s.enclosing_function_body.is_empty(), "no source may ride");
    // The class/waiver key downstream: `secret.<rule_id>`.
    assert_eq!(s.site_key(), "internal/cfg.go:1:secret:github_token");
}

// --- allowlist / false-positive hooks ---

#[test]
fn allowlist_suppresses_placeholders_and_inline_allow() {
    // AWS's own documented example key: contains EXAMPLE.
    let doc = "aws = \"AKIAIOSFODNN7EXAMPLE\"\n";
    assert!(
        scan_bytes("a.py", doc).findings.is_empty(),
        "EXAMPLE key must not flag"
    );

    // Interpolation / template placeholders.
    let interp = "api_key = \"${API_KEY_FROM_ENV}\"\n";
    assert!(scan_bytes("a.py", interp).findings.is_empty());

    // Inline allow pragmas: ours and gitleaks's (migration-friendly).
    let ours = format!("gh = \"{}\" # rvlscan:allow\n", github_token());
    assert!(scan_bytes("a.py", &ours).findings.is_empty());
    let theirs = format!("gh = \"{}\" # gitleaks:allow\n", github_token());
    assert!(scan_bytes("a.py", &theirs).findings.is_empty());
}

#[test]
fn specific_rule_shadows_generic_on_the_same_line() {
    // `token = "ghp_..."` matches both github_token and the generic
    // assignment rule; one secret must be ONE finding.
    let line = format!("token = \"{}\"\n", github_token());
    let found = scan_bytes("a.py", &line).findings;
    assert_eq!(rule_ids(&found), vec!["github_token"]);
}

// --- walk behavior: binary / vendored / lockfile skip ---

#[test]
fn walk_skips_binary_vendored_lockfiles_and_huge_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let planted = format!("k = \"{}\"\n", aws_key());

    // A real hit in a normal file.
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(root.join("src/app.py"), &planted).unwrap();
    // Vendored dirs are skipped.
    std::fs::create_dir_all(root.join("node_modules/x")).unwrap();
    std::fs::write(root.join("node_modules/x/a.js"), &planted).unwrap();
    std::fs::create_dir_all(root.join("vendor")).unwrap();
    std::fs::write(root.join("vendor/v.go"), &planted).unwrap();
    // Lockfiles are skipped.
    std::fs::write(root.join("Cargo.lock"), &planted).unwrap();
    // Binary content (NUL byte) is skipped.
    let mut bin = planted.clone().into_bytes();
    bin.insert(0, 0u8);
    std::fs::write(root.join("blob.dat"), &bin).unwrap();
    // Minified assets are skipped.
    std::fs::write(root.join("app.min.js"), &planted).unwrap();
    // Files over the size cap are skipped.
    let mut huge = String::with_capacity(1_100_000);
    huge.push_str(&planted);
    while huge.len() <= 1_048_576 {
        huge.push_str("padding padding padding padding padding padding\n");
    }
    std::fs::write(root.join("huge.txt"), &huge).unwrap();

    let found = scan_root(root).findings;
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].file, "src/app.py");
}

#[test]
fn scan_root_is_deterministic_and_repo_relative() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("b")).unwrap();
    std::fs::write(root.join("b/two.py"), format!("k = \"{}\"\n", aws_key())).unwrap();
    std::fs::write(
        root.join("a_one.env"),
        format!("gh = \"{}\"\n", github_token()),
    )
    .unwrap();

    let found = scan_root(root).findings;
    let files: Vec<&str> = found.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(
        files,
        vec!["a_one.env", "b/two.py"],
        "sorted, repo-relative"
    );
}

// --- weak / default credentials ---

#[test]
fn weak_shipped_credentials_are_found_despite_low_entropy() {
    // Neither reached the entropy gate: they failed the PATTERN, because a
    // leading \b blocked snake_case identifiers, "passphrase" was not in the
    // vocabulary, and values had to be quoted and >=16 chars.
    for line in [
        "admin_password = password1234",
        "DEFAULT_VAULT_PASSPHRASE = \"orchard-default-vault-passphrase-for-local-only\"",
    ] {
        let f = scan_bytes("conf/app.ini", line).findings;
        assert!(
            f.iter().any(|x| x.rule_id == "weak_default_credential"),
            "weak shipped credential must fire: {line}"
        );
    }
}

// --- names are not credentials; expressions are not literals --
//
// Every one of them is a NAME or an EXPRESSION.

#[test]
fn identifier_shaped_values_are_not_high_entropy_secrets() {
    for (file, line) in [
        // A config key-name mapping table: the dict KEY contains `api_key`, so
        // the site reads as secret-named; the VALUE is an env var NAME that
        // scores over the generic rule's entropy gate.
        (
            "migrations/versions/3ff2c63645b8_reshape.py",
            "    'harvest.sync.api_key': 'ORCHARD_HARVEST_SYNC_API_KEY',",
        ),
        (
            "migrations/versions/3ff2c63645b8_reshape.py",
            "    'oauth.oidc.client_secret': 'oauth.client_secret',",
        ),
        // The same table read the other way: the VALUE is a dotted config path.
        ("routers/audio.py", "    'API_KEY': 'ledger.sync.api_key',"),
        (
            "routers/audio.py",
            "    'OPENAI_API_KEY': 'audio.tts.openai.api_key',",
        ),
        // A natural-language phrase in an i18n translation file.
        (
            "src/lib/i18n/locales/de-DE/translation.json",
            "\t\"Application DN Password\": \"Anwendungs-DN-Passwort\",",
        ),
        // An HTML autocomplete attribute, not an assignment of anything.
        (
            "src/routes/auth/+page.svelte",
            "autocomplete={mode === 'signup' ? 'new-password' : 'current-password'}",
        ),
    ] {
        let f = scan_bytes(file, line).findings;
        assert!(
            f.is_empty(),
            "identifier/phrase must not flag: {line} -> {f:?}"
        );
    }
}

#[test]
fn a_bare_identifier_right_hand_side_is_never_a_weak_default() {
    // No literal appears anywhere on these lines: the right-hand side is a
    // parameter (Python) and a variable (TypeScript). A weak default needs
    // something actually written down to be weak.
    for (file, line) in [
        (
            "backend/open_webui/models/auths.py",
            "            member.password = incoming_password",
        ),
        (
            "src/lib/apis/auths/index.ts",
            "\t\t\tnew_password: newPassword",
        ),
        ("app/models.py", "        self.password = hashed"),
        ("cfg.go", "\tcfg.Password = envPassword"),
    ] {
        let f = scan_bytes(file, line).findings;
        assert!(
            !f.iter().any(|x| x.rule_id == "weak_default_credential"),
            "non-literal assignment must not flag: {line} -> {f:?}"
        );
    }
}

#[test]
fn quoted_weak_defaults_in_code_still_fire() {
    for (file, line) in [
        (
            "backend/open_webui/retrieval/vector/dbs/oracle23ai.py",
            "ORACLE_DB_PASSWORD = \"Welcome123456\"",
        ),
        (
            "backend/open_webui/routers/auths.py",
            "        admin_password = 'admin'",
        ),
        ("src/config.ts", "const dbPassword = 'changeit'"),
    ] {
        let f = scan_bytes(file, line).findings;
        assert!(
            f.iter().any(|x| x.rule_id == "weak_default_credential"),
            "quoted weak credential must still fire: {line} -> {f:?}"
        );
    }
    // And an UNQUOTED value in a config format, where unquoted IS the literal.
    let ini = scan_bytes("conf/basic_auth.ini", "admin_password = password1234").findings;
    assert!(
        ini.iter().any(|x| x.rule_id == "weak_default_credential"),
        "unquoted .ini literal must still fire: {ini:?}"
    );
}

#[test]
fn real_credential_shapes_survive_the_name_shape_narrowing() {
    // The narrowing must not touch the detection path. Each value below is a
    // credential SHAPE — provider-prefixed, base64, hex — none of which is a
    // separator-joined identifier.
    let cases: [(&str, &str, &str); 6] = [
        ("api_key = \"@\"", &gcp_key(), "gcp_api_key"),
        (
            "aws_secret_access_key = \"@\"",
            &aws_secret(),
            "aws_secret_access_key",
        ),
        (
            "client_secret = \"@\"",
            &generic_secret(),
            "generic_api_key",
        ),
        // 32 hex chars: high entropy, no separators.
        (
            "token = \"@\"",
            "a3f9d2b8c1e47f60a9b2c3d4e5f60718",
            "generic_api_key",
        ),
        // URL-safe base64 blob with underscores AND dashes, mixed case + digits:
        // separators are present but the tokens are not alphabetic words.
        (
            "private_key = \"@\"",
            "kR9_pQ2-vX7mZ4nT6yB1cE8fH3jL0aGw",
            "generic_api_key",
        ),
        // All-caps with underscores would be name-shaped -- unless it is hex,
        // which carries digits and no word tokens.
        (
            "apikey = \"@\"",
            "9F3A2B7C4D1E6F80A5B9C2D3E4F60718",
            "generic_api_key",
        ),
    ];
    for (tmpl, value, want) in cases {
        let line = tmpl.replace('@', value);
        let f = scan_bytes("app/config.py", &line).findings;
        assert!(
            f.iter().any(|x| x.rule_id == want),
            "real credential must still fire as {want}: {line} -> {f:?}"
        );
    }
}

#[test]
fn code_references_and_key_names_are_not_credentials() {
    // `password = inbound.login.password` READS a value; the dotted
    // form passed the value character class on the first version of this rule.
    // `PASSWORD = "password"` names a config key rather than setting a secret.
    for line in [
        "password = inbound.login.password",
        "PASSWORD = \"password\"",
        "api_key = os.environ[\"API_KEY\"]",
        "password_hash = \"a3f9d2b8c1e47f60a9b2c3d4e5f60718\"",
    ] {
        let f = scan_bytes("app/config.py", line).findings;
        assert!(
            !f.iter().any(|x| x.rule_id == "weak_default_credential"),
            "must not flag: {line}"
        );
    }
}

// --- one classifier: every candidate gets a class ---

/// The safe counts of a scan that holds one safe line of `class`.
fn one_safe(class: CredentialClass) -> SafeCounts {
    let mut want = SafeCounts::default();
    match class {
        CredentialClass::Reference => want.reference = 1,
        CredentialClass::Template => want.template = 1,
        CredentialClass::Placeholder => want.placeholder = 1,
        CredentialClass::Name => want.name = 1,
        other => panic!("{other:?} is not a safe class"),
    }
    want
}

#[test]
fn each_safe_class_has_a_line_that_classifies_to_it() {
    for (file, line, class) in [
        // An unquoted right-hand side in a language that always quotes.
        (
            "orchard/accounts.py",
            "    member.password = incoming_password",
            CredentialClass::Reference,
        ),
        // An unquoted dotted value anywhere.
        (
            "orchard/settings.ini",
            "vault_password = form.login.password",
            CredentialClass::Reference,
        ),
        (
            "deploy/orchard.env",
            "LEDGER_PASSWORD=${ORCHARD_LEDGER_PASSWORD}",
            CredentialClass::Template,
        ),
        (
            "web/orchard.ts",
            "  ledgerPassword: process.env.LEDGER_PASSWORD",
            CredentialClass::Template,
        ),
        (
            "orchard/defaults.yaml",
            "ledger_password: password",
            CredentialClass::Placeholder,
        ),
        (
            "orchard/defaults.yaml",
            "ledger_password: sample1234",
            CredentialClass::Placeholder,
        ),
        (
            "orchard/keymap.py",
            "    'ledger.api_key': 'ORCHARD_LEDGER_API_KEY',",
            CredentialClass::Name,
        ),
    ] {
        let scan = scan_bytes(file, line);
        assert!(scan.findings.is_empty(), "{line} -> {:?}", scan.findings);
        assert_eq!(scan.safe, one_safe(class), "{line}");
        assert!(class.is_safe());
    }
}

#[test]
fn each_unsafe_class_has_a_line_that_classifies_to_it() {
    let strong = ["Zq7Lm2Vx9P", "c4Rt8Kw1Hn"].concat();
    for (file, line, class, severity) in [
        (
            "orchard/tokens.toml".to_string(),
            format!("ci_token = \"{}\"", github_token()),
            CredentialClass::KnownToken,
            "high",
        ),
        (
            "orchard/client.go".to_string(),
            format!("var apiKey = \"{strong}\""),
            CredentialClass::StrongLiteral,
            "medium",
        ),
        (
            "orchard/db.py".to_string(),
            "LEDGER_DB_PASSWORD = \"Orchard20240101\"".to_string(),
            CredentialClass::WeakLiteral,
            "high",
        ),
    ] {
        let scan = scan_bytes(&file, &line);
        assert_eq!(scan.findings.len(), 1, "{line} -> {:?}", scan.findings);
        let f = &scan.findings[0];
        assert_eq!(f.class, class, "{line}");
        assert_eq!(f.severity, severity, "{line}");
        assert!(!class.is_safe());
        // A line with a finding is never also counted safe.
        assert_eq!(scan.safe, SafeCounts::default(), "{line}");
    }
}

#[test]
fn class_serializes_as_stable_snake_case() {
    for class in [
        CredentialClass::Reference,
        CredentialClass::Template,
        CredentialClass::Placeholder,
        CredentialClass::Name,
        CredentialClass::KnownToken,
        CredentialClass::StrongLiteral,
        CredentialClass::WeakLiteral,
    ] {
        assert_eq!(
            serde_json::to_value(class).unwrap(),
            serde_json::Value::String(class.as_str().to_string())
        );
    }
    assert_eq!(CredentialClass::WeakLiteral.as_str(), "weak_literal");
    assert_eq!(CredentialClass::KnownToken.as_str(), "known_token");
}

#[test]
fn a_name_one_rule_dropped_is_dropped_by_every_rule() {
    // An env var NAME on the right of a password key. It is credential-shaped
    // for both assignment rules: over the high-entropy floor, and inside the
    // weak vocabulary. Only the high-entropy rule judged names, so the weak
    // rule used to report it. Every rule judges names now.
    let value = "ORCHARD_VAULT_PASSWORD_REF";
    assert!(shannon_entropy(value) >= 3.5);
    for file in ["orchard/vault.py", "orchard/vault.yaml"] {
        let line = format!("vault_password = \"{value}\"");
        let scan = scan_bytes(file, &line);
        assert!(scan.findings.is_empty(), "{line} -> {:?}", scan.findings);
        assert_eq!(scan.safe, one_safe(CredentialClass::Name), "{file}");
    }
}

#[test]
fn safe_counts_are_the_same_on_every_run() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("orchard")).unwrap();
    std::fs::write(
        root.join("orchard/accounts.py"),
        "member.password = incoming_password\nPASSWORD = \"password\"\n",
    )
    .unwrap();
    std::fs::write(
        root.join("orchard/stack.env"),
        "LEDGER_PASSWORD=${ORCHARD_LEDGER_PASSWORD}\nBROKER_SECRET=$ORCHARD_BROKER\n",
    )
    .unwrap();
    std::fs::write(
        root.join("orchard/keymap.py"),
        "    'ledger.api_key': 'ORCHARD_LEDGER_API_KEY',\n",
    )
    .unwrap();
    let first = scan_root(root).safe;
    assert_eq!(
        first,
        SafeCounts {
            reference: 1,
            template: 2,
            placeholder: 1,
            name: 1,
        }
    );
    assert_eq!(first.total(), 5);
    let order: Vec<CredentialClass> = first.by_class().iter().map(|(c, _)| *c).collect();
    assert_eq!(order, CredentialClass::SAFE.to_vec());
    for _ in 0..8 {
        assert_eq!(scan_root(root).safe, first);
    }
}

#[test]
fn a_weak_literal_finding_carries_no_raw_value() {
    let weak = "Orchard20240101";
    let line = format!(
        "LEDGER_DB_PASSWORD = \"{weak}\"\napi_key = \"{}\"\n",
        generic_secret()
    );
    let found = scan_bytes("orchard/db.py", &line).findings;
    assert_eq!(found.len(), 2, "{found:?}");
    let serialized = serde_json::to_string(&found).unwrap();
    assert!(
        serialized.contains("\"class\":\"weak_literal\""),
        "{serialized}"
    );
    assert!(
        !serialized.contains(weak) && !serialized.contains(&generic_secret()),
        "raw value leaked into serialized findings: {serialized}"
    );
    let sites = serde_json::to_string(&to_sites(&found, "snap")).unwrap();
    assert!(!sites.contains(weak), "raw value leaked into packet sites");
}

// --- connection URL passwords ---

/// A 20-char inline URL password over the high-entropy floor. Assembled so
/// no credential-shaped URL sits whole in this source.
fn strong_url_word() -> String {
    ["Wq4Tn8Lz2R", "x6Pk9Hs3Vb"].concat()
}

fn ledger_url(userinfo: &str) -> String {
    format!("LEDGER_URL = \"postgresql://ledger:{userinfo}@db.thistlewick.internal:5432/ledger\"")
}

#[test]
fn an_inline_weak_url_password_is_a_blocking_weak_literal() {
    for file in [
        "thistlewick/settings.py",
        "thistlewick/stack.yaml",
        "thistlewick/app.env",
    ] {
        let scan = scan_bytes(file, &ledger_url("Thistle2024"));
        assert_eq!(rule_ids(&scan.findings), vec!["dsn_password"], "{file}");
        let f = &scan.findings[0];
        assert_eq!(f.class, CredentialClass::WeakLiteral, "{file}");
        assert_eq!(f.severity, "high", "{file}");
        assert_eq!(scan.safe, SafeCounts::default(), "{file}");
    }
}

#[test]
fn an_inline_high_entropy_url_password_is_a_strong_literal() {
    let scan = scan_bytes("thistlewick/settings.py", &ledger_url(&strong_url_word()));
    assert_eq!(rule_ids(&scan.findings), vec!["dsn_password"]);
    assert_eq!(scan.findings[0].class, CredentialClass::StrongLiteral);
}

#[test]
fn a_templated_or_placeholder_url_password_is_safe() {
    for (userinfo, class) in [
        ("${DB_PASS}", CredentialClass::Template),
        ("%s", CredentialClass::Template),
        ("{{ db_pass }}", CredentialClass::Template),
        ("<DB_PASS>", CredentialClass::Template),
        ("password", CredentialClass::Placeholder),
        ("changeme", CredentialClass::Placeholder),
    ] {
        let line = ledger_url(userinfo);
        let scan = scan_bytes("thistlewick/settings.py", &line);
        assert!(scan.findings.is_empty(), "{line} -> {:?}", scan.findings);
        assert_eq!(scan.safe, one_safe(class), "{line}");
    }
}

#[test]
fn a_url_with_no_or_an_empty_password_is_no_candidate() {
    for line in [
        "LEDGER_URL = \"postgresql://ledger@db.thistlewick.internal/ledger\"",
        "LEDGER_URL = \"postgresql://ledger:@db.thistlewick.internal/ledger\"",
        "STATUS_URL = \"https://status.thistlewick.internal:8443/health\"",
        "MIRROR = \"https://mirror.thistlewick.internal:8443/pkg@2.1.0\"",
    ] {
        let scan = scan_bytes("thistlewick/settings.py", line);
        assert!(scan.findings.is_empty(), "{line} -> {:?}", scan.findings);
        assert_eq!(scan.safe, SafeCounts::default(), "{line}");
    }
}

#[test]
fn a_token_in_a_url_is_one_finding_from_its_token_rule() {
    let line = format!(
        "remote = \"https://ci-bot:{}@git.thistlewick.internal/ledger.git\"",
        github_token()
    );
    let found = scan_bytes("thistlewick/remote.toml", &line).findings;
    assert_eq!(rule_ids(&found), vec!["github_token"], "{found:?}");
}

#[test]
fn a_url_password_finding_carries_no_raw_value() {
    let strong = strong_url_word();
    let content = format!("{}\n{}\n", ledger_url("Thistle2024"), ledger_url("Tw24"));
    let mut found = scan_bytes("thistlewick/settings.py", &content).findings;
    found.extend(scan_bytes("thistlewick/other.py", &ledger_url(&strong)).findings);
    assert_eq!(found.len(), 3, "{found:?}");
    let serialized = serde_json::to_string(&found).unwrap();
    let sites = serde_json::to_string(&to_sites(&found, "snap")).unwrap();
    for raw in ["Thistle2024", "Tw24", strong.as_str()] {
        assert!(!serialized.contains(raw), "{raw} leaked: {serialized}");
        assert!(
            !sites.contains(raw),
            "{raw} leaked into packet sites: {sites}"
        );
    }
}

// --- connection URL passwords in documentation and on the local machine ---

/// The scope override each finding of a one-file scan gets: None keeps the
/// path rules'.
fn scopes(file: &str, content: &str) -> Vec<Option<rvl_core::ScopeClass>> {
    to_sites(&scan_bytes(file, content).findings, "snap")
        .into_iter()
        .map(|s| s.scope_override)
        .collect()
}

fn larkspur_url(host: &str) -> String {
    [
        "postgres://",
        "ledger:",
        "Thistle2024",
        "@",
        host,
        ":5432/ledger",
    ]
    .concat()
}

#[test]
fn a_url_password_in_a_guide_outside_docs_is_advisory() {
    let guide = format!("# Backups\n\n```\npg_dump {}\n```\n", larkspur_url("db"));
    for file in [
        "assistants/guides/backups.md",
        "guides/Backups.MDX",
        "handbook/restore.rst",
        "handbook/restore.adoc",
    ] {
        let scan = scan_bytes(file, &guide);
        assert_eq!(rule_ids(&scan.findings), vec!["dsn_password"], "{file}");
        assert_eq!(scan.findings[0].class, CredentialClass::WeakLiteral);
        assert_eq!(
            scopes(file, &guide),
            vec![Some(rvl_core::ScopeClass::TestSupport)],
            "{file}"
        );
    }
}

#[test]
fn a_url_password_in_a_golden_data_file_is_advisory() {
    let line = format!("bad_setting: {}\n", larkspur_url("db.larkspur.internal"));
    for file in [
        "lint/golden/bad_dsn.yaml",
        "lint/testdata/goldens/bad_dsn.txt",
    ] {
        assert_eq!(
            scopes(file, &line),
            vec![Some(rvl_core::ScopeClass::TestSupport)],
            "{file}"
        );
    }
}

#[test]
fn a_url_password_for_the_local_machine_is_advisory() {
    for host in ["localhost", "LOCALHOST", "127.0.0.1", "[::1]", "0.0.0.0"] {
        for (file, line) in [
            (
                "larkspur/db.py",
                format!("# connect with {}\n", larkspur_url(host)),
            ),
            (
                "larkspur/local.env",
                format!("DATABASE_URL={}\n", larkspur_url(host)),
            ),
        ] {
            let scan = scan_bytes(file, &line);
            assert_eq!(rule_ids(&scan.findings), vec!["dsn_password"], "{line}");
            assert!(scan.findings[0].local_host, "{line}");
            assert_eq!(
                scopes(file, &line),
                vec![Some(rvl_core::ScopeClass::TestSupport)],
                "{line}"
            );
            // The finding keeps a flag, never the host or the password.
            let json = serde_json::to_string(&scan.findings).unwrap();
            assert!(!json.contains("Thistle2024"), "{json}");
        }
    }
    // A host that only starts like a local one is not one.
    let line = format!(
        "DATABASE_URL={}\n",
        larkspur_url("localhost.larkspur.internal")
    );
    assert_eq!(scopes("larkspur/app.env", &line), vec![None]);
}

#[test]
fn a_url_of_placeholder_words_is_no_finding() {
    for line in [
        ["/// Format: http://", "user:", "pass", "@host:port"].concat(),
        [
            "/// Format: http://",
            "user:",
            "PWD",
            "@db.larkspur.internal/x",
        ]
        .concat(),
        [
            "url = \"http://",
            "user:",
            "YourPassword",
            "@db.larkspur.internal\"",
        ]
        .concat(),
        ["url = \"http://", "user:", "*", "@db.larkspur.internal\""].concat(),
        [
            "url = \"http://",
            "user:",
            "Larkspur2024",
            "@hostname/ledger\"",
        ]
        .concat(),
        ["url = \"http://", "user:", "Larkspur2024", "@server:5432\""].concat(),
        [
            "msgid \"https://",
            "benutzer:",
            "kennwort",
            "@rechner:port\"",
        ]
        .concat(),
        ["see http://", "host:", "port", "@other.example/"].concat(),
        ["msgstr \"https://", "用户名:", "密码", "@主机名:端口\""].concat(),
        ["msgstr \"https://", "имя:", "пароль", "@сервер:порт\""].concat(),
    ] {
        let scan = scan_bytes("larkspur/client.rs", &line);
        assert!(scan.findings.is_empty(), "{line} -> {:?}", scan.findings);
        assert_eq!(scan.safe, one_safe(CredentialClass::Placeholder), "{line}");
    }
}

#[test]
fn a_url_password_for_a_remote_host_outside_documentation_still_blocks() {
    let url = larkspur_url("db.larkspur.internal");
    for (file, line) in [
        ("larkspur/settings.py", format!("LEDGER_URL = \"{url}\"\n")),
        ("larkspur/stack.yaml", format!("ledger_url: {url}\n")),
        ("larkspur/app.env", format!("LEDGER_URL={url}\n")),
    ] {
        let scan = scan_bytes(file, &line);
        assert_eq!(rule_ids(&scan.findings), vec!["dsn_password"], "{file}");
        assert!(!scan.findings[0].local_host, "{file}");
        assert_eq!(scopes(file, &line), vec![None], "{file}");
    }
}

#[test]
fn a_percent_encoded_url_password_for_a_remote_host_still_blocks() {
    let line = [
        "LEDGER_URL = \"postgres://",
        "ledger:",
        "Th%C3%ADstle2024",
        "@db.larkspur.internal:5432/ledger\"\n",
    ]
    .concat();
    let scan = scan_bytes("larkspur/settings.py", &line);
    assert_eq!(rule_ids(&scan.findings), vec!["dsn_password"]);
    assert!(!scan.findings[0].local_host);
}

#[test]
fn a_strong_literal_in_a_guide_outside_docs_still_blocks() {
    let line = format!(
        "pg_dump {}\n",
        [
            "postgres://",
            "ledger:",
            &strong_url_word(),
            "@db:5432/ledger"
        ]
        .concat()
    );
    let scan = scan_bytes("assistants/guides/backups.md", &line);
    assert_eq!(scan.findings[0].class, CredentialClass::StrongLiteral);
    assert_eq!(scopes("assistants/guides/backups.md", &line), vec![None]);
    // A provider token in a guide keeps its grade too.
    let token = format!("token: \"{}\"\n", github_token());
    assert_eq!(scopes("assistants/guides/ci.md", &token), vec![None]);
}
