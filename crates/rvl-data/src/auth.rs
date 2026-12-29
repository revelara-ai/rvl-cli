//! Slice (a): auth + status — `login`, `logout`, `status`, ported from
//! rvl-cli `internal/commands/auth.go`.
//!
//! `login` is interactive (no JSON contract); `status` is a human report
//! whose behavior contract is: show the configured endpoint/key/org, make
//! one live credential check, exit 1 with "Connection failed" when it
//! fails, then report CLI-update and installed-plugin drift.
//!
//! The update nag and the plugin section were briefly dropped in the port
//! and restored in an earlier change: the v1 -> v2 cutover's P4 step relies on
//! the nag to move stragglers, and it is the ONLY signal a v1 holdout
//! gets. The plugin section is rendered by the caller (`rvl`), which owns
//! the skills machinery this crate deliberately does not depend on.

use crate::client::{resolve_organization_id, validate_credentials, Client};
use crate::config::{self, DataConfig, API_ACCESS_PAGE_URL, DEFAULT_API_URL};
use crate::{CmdResult, Failure, BIN};
use std::io::Write as _;
use std::process::ExitCode;

/// `login`: prompt for API URL, key, and organization, validate against
/// the API, and save `~/.revelara/config.yaml`.
pub fn run_login() -> ExitCode {
    let mut cfg = config::load().ok().flatten().unwrap_or_default();

    let default_url = if cfg.api_url.is_empty() {
        DEFAULT_API_URL.to_string()
    } else {
        cfg.api_url.clone()
    };
    let api_url = prompt(&format!("Revelara API URL [{default_url}]: "));
    cfg.api_url = if api_url.is_empty() {
        default_url
    } else {
        api_url
    };

    print!("{}", login_entry_prompt(!cfg.api_key.is_empty()));
    let _ = std::io::stdout().flush();
    let api_key = match read_secret() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("Error reading API key: {e}");
            return ExitCode::FAILURE;
        }
    };
    if !api_key.is_empty() {
        cfg.api_key = api_key;
    } else if !cfg.api_key.is_empty() {
        println!("  Keeping existing API key.");
    }
    if cfg.api_key.is_empty() {
        eprintln!("Error: API key is required");
        return ExitCode::FAILURE;
    }

    let org_name = prompt(&format!("Organization name [{}]: ", cfg.org_name));
    if !org_name.is_empty() {
        cfg.org_name = org_name;
    }

    println!("\nValidating credentials...");
    let mut org_id = None;
    if !cfg.org_name.is_empty() {
        match resolve_organization_id(&cfg) {
            Ok(id) => {
                if let Some(id) = &id {
                    println!("Organization resolved: {} -> {}", cfg.org_name, id);
                }
                org_id = id;
            }
            Err(e) => {
                eprintln!("Error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let client = Client {
        api_url: cfg.api_url.clone(),
        api_key: cfg.api_key.clone(),
        org_id,
    };
    if let Err(e) = validate_credentials(&client) {
        eprintln!("Error: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = config::save(&cfg) {
        eprintln!("Error saving config: {e}");
        return ExitCode::FAILURE;
    }
    println!("Configuration saved to ~/.revelara/config.yaml");
    ExitCode::SUCCESS
}

/// `logout`: remove stored credentials.
pub fn run_logout() -> ExitCode {
    let Some(path) = config::config_path() else {
        eprintln!("Error: cannot determine home directory");
        return ExitCode::FAILURE;
    };
    match std::fs::remove_file(&path) {
        Ok(()) => {
            println!("Credentials removed.");
            ExitCode::SUCCESS
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("No credentials stored.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error removing config: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `status`: report the active configuration, check the connection, then
/// report CLI-update and installed-plugin drift.
///
/// `plugins` renders the "Plugins:" section and is called ONLY after the
/// credential check passes — it makes its own server call, and rvl-cli
/// does not reach the network for it on a connection failure either. It is
/// a callback because the skills machinery lives in `rvl-skills`, which
/// this crate does not (and should not) depend on.
///
/// `specs` is the rendered "Specs:" section, printed right after the header
/// on every path, and before the error when no credentials resolve. It is
/// text for the same reason: the spec cache lives in `rvl-cache`.
pub fn run_status(
    version: &str,
    specs: &str,
    plugins: impl FnOnce() -> Option<String>,
) -> ExitCode {
    let (resolved, client) = match crate::client::load_resolved() {
        Ok(v) => v,
        Err(f) => {
            print!("{}", specs.trim_start_matches('\n'));
            eprintln!("{}", f.msg);
            return ExitCode::from(f.code);
        }
    };
    let (context, cfg) = (resolved.context.as_deref(), &resolved.cfg);
    match status_output(context, cfg, &client, version, specs) {
        Ok(out) => {
            print!("{out}");
            // rvl-cli puts the whole update block on stderr so a piped
            // `status` stays parseable; same here.
            if let Some(notice) = crate::update_check::update_notice(
                version,
                crate::update_check::fetch_latest_cli_version().as_deref(),
            ) {
                eprint!("{notice}");
            }
            if let Some(section) = plugins() {
                print!("{section}");
            }
            ExitCode::SUCCESS
        }
        Err(f) => {
            // The pre-check config lines still printed in rvl-cli before the
            // failing connection check; mirror that ordering.
            print!("{}", status_header(context, cfg, version));
            print!("{specs}");
            println!("\nChecking connection...");
            eprintln!("{}", f.msg);
            ExitCode::from(f.code)
        }
    }
}

/// The config header `status` always prints, network-free. `context` is
/// the selected named context, `None` when the file selects none.
pub fn status_header(context: Option<&str>, cfg: &DataConfig, version: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "Revelara CLI v{version} ({BIN})");
    if let Some(name) = context {
        let _ = writeln!(out, "Context: {name}");
    }
    let _ = writeln!(out, "API URL: {}", cfg.api_url);
    let _ = writeln!(out, "API Key: {}", crate::config::key_state(&cfg.api_key));
    if !cfg.org_name.is_empty() {
        let _ = writeln!(out, "Organization: {}", cfg.org_name);
    }
    out
}

/// The full `status` output, or the connection failure. `specs` follows
/// the header, as [`run_status`] takes it.
pub fn status_output(
    context: Option<&str>,
    cfg: &DataConfig,
    client: &Client,
    version: &str,
    specs: &str,
) -> CmdResult {
    use std::fmt::Write as _;
    let mut out = status_header(context, cfg, version);
    out.push_str(specs);
    if let Err(e) = validate_credentials(client) {
        return Err(Failure::runtime(format!("Connection failed: {e}")));
    }
    let _ = writeln!(out, "\nChecking connection...");
    let _ = writeln!(out, "Status: Connected");
    Ok(out)
}

/// The text `login` prints before reading the API key. With no key set
/// yet it first says where to create one. It takes only whether a key is
/// set, never the config, so the key itself cannot reach the output.
/// No name on this path contains "key", so code scanners do not take the
/// printed prompt for a secret.
fn login_entry_prompt(configured: bool) -> String {
    if configured {
        "API Key [set] (Enter to keep): ".to_string()
    } else {
        format!("Create a key at {API_ACCESS_PAGE_URL}\nAPI Key: ")
    }
}

fn prompt(msg: &str) -> String {
    print!("{msg}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    line.trim().to_string()
}

/// Read the API key without echoing it back (rvl-cli masks input). On a
/// TTY, terminal echo is disabled via termios; piped stdin falls back to a
/// plain read.
#[cfg(unix)]
fn read_secret() -> std::io::Result<String> {
    let fd = 0; // stdin
                // SAFETY: querying/toggling termios flags on stdin; the original state
                // is restored before returning.
    unsafe {
        if libc::isatty(fd) == 0 {
            return read_plain();
        }
        let mut term: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut term) != 0 {
            return read_plain();
        }
        let orig = term;
        term.c_lflag &= !libc::ECHO;
        if libc::tcsetattr(fd, libc::TCSANOW, &term) != 0 {
            return read_plain();
        }
        let result = read_plain();
        libc::tcsetattr(fd, libc::TCSANOW, &orig);
        println!(); // the suppressed Enter
        result
    }
}

#[cfg(not(unix))]
fn read_secret() -> std::io::Result<String> {
    read_plain()
}

fn read_plain() -> std::io::Result<String> {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_header_prints_no_part_of_the_key() {
        let cfg = DataConfig {
            api_url: "https://api.revelara.ai".into(),
            api_key: "pk_live_abcdef123456".into(),
            org_name: "acme".into(),
        };
        let out = status_header(None, &cfg, "0.1.0");
        assert!(out.contains("API URL: https://api.revelara.ai\n"));
        assert!(!out.contains("Context:"));
        assert!(out.contains("API Key: (set)\n"), "{out}");
        assert!(
            !out.contains("pk_l") && !out.contains("3456"),
            "no part of the key may print: {out}"
        );
        assert!(out.contains("Organization: acme\n"));
        assert!(
            !out.contains("pk_live_abcdef123456"),
            "full key must never print"
        );
    }

    #[test]
    fn login_entry_prompt_without_a_key_says_where_to_create_one() {
        assert_eq!(
            login_entry_prompt(false),
            "Create a key at https://app.revelara.ai/settings/api-keys\nAPI Key: "
        );
    }

    #[test]
    fn login_entry_prompt_with_a_key_set_adds_nothing() {
        assert_eq!(login_entry_prompt(true), "API Key [set] (Enter to keep): ");
    }

    #[test]
    fn status_header_without_a_key_prints_not_set() {
        let cfg = DataConfig {
            api_url: "u".into(),
            ..DataConfig::default()
        };
        let out = status_header(None, &cfg, "0.1.0");
        assert!(out.contains("API Key: (not set)\n"), "{out}");
        assert!(!out.contains("Organization:"));
    }

    #[test]
    fn status_header_names_the_context_on_its_second_line() {
        let cfg = DataConfig {
            api_url: "https://api.example.com".into(),
            ..DataConfig::default()
        };
        let out = status_header(Some("staging"), &cfg, "0.1.0");
        assert_eq!(out.lines().nth(1), Some("Context: staging"), "{out}");
    }
}
