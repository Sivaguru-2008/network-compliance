//! Deterministic Juniper Junos parser: a port of `auditor/parsers/junos.py`,
//! restricted to the sixteen fields the CIS Junos rule pack reads.
//!
//! This is the vendor that tests whether the baseline is genuinely
//! vendor-neutral or merely Cisco-shaped. Two input formats reduce to the same
//! list of statements before any field is read:
//!
//! * **set format** (`show configuration | display set`), where `deactivate`
//!   lines mark a path as configured but not in effect;
//! * **braces format** (`show configuration`), where a block or leaf may carry
//!   an `inactive:` marker.
//!
//! Statements keep the line number of the original file, so evidence cites the
//! line the operator handed over, and a statement's meaning is its full path,
//! not its last word: `ssh` under `system services` enables the SSH server,
//! while `ssh` under `system services netconf` does not.
//!
//! Absence is mostly conclusive on Junos (a service that is not written is not
//! offered); the exceptions the reference escalates rather than guesses are the
//! SSH protocol version and the password minimum length, both release-dependent
//! defaults.
//!
//! Known approximation, as in [`crate::ios`]: `str.isdigit()` is taken as ASCII
//! digits. Python would accept other Unicode digits here and then fail in
//! `int()` for some of them.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde_json::{json, Value};

use crate::ios::ParseError;
use crate::model::{Baseline, Obs};
use crate::pytext;

/// Management transports that carry credentials in cleartext.
const PLAINTEXT_SERVICES: [&str; 4] = ["telnet", "ftp", "finger", "xnm-clear-text"];
/// Every `system services` child treated as an interactive management transport.
const MANAGEMENT_SERVICES: [&str; 5] = ["telnet", "ftp", "finger", "xnm-clear-text", "ssh"];

/// Fields the rule pack reads; anything unset is UNKNOWN, as the reference does.
const FIELDS: [&str; 16] = [
    "aaa_enabled",
    "enable_secret_set",
    "http_server_enabled",
    "logging_buffered",
    "logging_enabled",
    "logging_hosts",
    "login_banner_present",
    "management_acl_applied",
    "ntp_servers",
    "password_encryption",
    "password_min_length",
    "snmp_communities",
    "ssh_version",
    "telnet_enabled",
    "vty_exec_timeout_seconds",
    "vty_transport_input",
];

/// One configuration statement, normalized to its set-format path.
struct Statement<'a> {
    path: Vec<String>,
    source_line: &'a str,
    line_number: usize,
    active: bool,
}

impl Statement<'_> {
    fn starts_with(&self, prefix: &[&str]) -> bool {
        self.path.len() >= prefix.len() && self.path.iter().zip(prefix).all(|(have, want)| have == want)
    }

    fn word(&self, index: usize) -> Option<&str> {
        self.path.get(index).map(String::as_str)
    }
}

pub fn parse(config_text: &str) -> Result<Baseline, ParseError> {
    parse_profiled(config_text, &|_| {})
}

/// [`parse`], marking each stage for the guest's cycle profiler (RQ6).
pub fn parse_profiled(config_text: &str, mark: &dyn Fn(&'static str)) -> Result<Baseline, ParseError> {
    if pytext::strip(config_text).is_empty() {
        return Err(ParseError("Configuration is empty.".to_string()));
    }
    let lines = pytext::splitlines(config_text);
    let (statements, seen_any) = read_statements(&lines);
    let config = Config { statements };
    if !seen_any {
        return Err(ParseError(
            "No Junos statements found. Expected either 'set' format (show configuration | display set) \
             or braces format (show configuration)."
                .to_string(),
        ));
    }
    mark("parse:index");

    let mut baseline = Baseline::new();
    config.services(&mut baseline);
    config.idle_timeout(&mut baseline);
    config.management_acl(&mut baseline);
    config.banner(&mut baseline);
    config.credentials(&mut baseline);
    config.password_policy(&mut baseline);
    config.aaa(&mut baseline);
    mark("parse:settings");
    config.snmp(&mut baseline);
    config.logging(&mut baseline);
    config.ntp(&mut baseline);
    mark("parse:snmp-log-ntp");

    // The reference leaves fields it does not evaluate as UNKNOWN (not
    // UNSUPPORTED as the IOS parser does), so the engine escalates them.
    for field in FIELDS {
        baseline.entry(field).or_insert(Obs::Unknown);
    }
    Ok(baseline)
}

// -- reading the two formats ----------------------------------------------

/// Returns the statements worth keeping, and whether the input contained any
/// statement at all (the reference errors on a configuration with none, and
/// that check must not see the filter below).
fn read_statements<'a>(lines: &[&'a str]) -> (Vec<Statement<'a>>, bool) {
    let is_set_format = lines.iter().any(|line| {
        let body = pytext::lstrip(line);
        for keyword in ["set", "deactivate"] {
            if let Some(rest) = strip_keyword(body, keyword) {
                if !rest.is_empty() {
                    return true;
                }
            }
        }
        false
    });
    if is_set_format {
        read_set_format(lines)
    } else {
        read_braces_format(lines)
    }
}

/// Only these roots are ever queried, so the rest of a backbone configuration
/// (protocols, policy-options, firewall, routing-options, and every interface
/// other than lo0) is dropped as it is read (RQ6 O6). Every `find`/`first`
/// prefix below starts with one of these, so the result is unchanged.
fn is_queried(path: &[String]) -> bool {
    queried(path.first().map(String::as_str), || path.get(1).map(String::as_str))
}

/// The same test over a brace stack, without flattening it.
fn stack_is_queried(stack: &[Vec<String>]) -> bool {
    let mut words = stack.iter().flatten().map(String::as_str);
    let first = words.next();
    queried(first, || words.next())
}

/// The same test over the raw text of a `set` line, before tokenising it.
fn text_is_queried(remainder: &str) -> bool {
    let mut words = remainder.split([' ', '\t', '\r', '\n']).filter(|w| !w.is_empty());
    let first = words.next();
    queried(first, || words.next())
}

fn queried<'w>(first: Option<&str>, second: impl FnOnce() -> Option<&'w str>) -> bool {
    match first {
        Some("system") | Some("snmp") => true,
        Some("interfaces") => second() == Some("lo0"),
        _ => false,
    }
}

/// `^<keyword>\s+` then the remainder with its leading whitespace removed;
/// `None` when the line does not start with the keyword and whitespace.
fn strip_keyword<'a>(body: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = body.strip_prefix(keyword)?;
    let trimmed = pytext::lstrip(rest);
    (trimmed.len() < rest.len()).then_some(trimmed)
}

/// `shlex.split`, falling back the way the reference does on an unbalanced quote.
fn tokenize(text: &str) -> Vec<String> {
    // Fast path: without a quote or escape, shlex is plain whitespace splitting.
    if !text.contains(['"', '\'', '\\']) {
        return text.split([' ', '\t', '\r', '\n']).filter(|w| !w.is_empty()).map(str::to_string).collect();
    }
    pytext::shlex_split(text).unwrap_or_else(|| {
        let cleaned = text.replace('"', "");
        pytext::split(&cleaned).into_iter().map(str::to_string).collect()
    })
}

fn read_set_format<'a>(lines: &[&'a str]) -> (Vec<Statement<'a>>, bool) {
    let mut statements = Vec::new();
    let mut deactivated: Vec<Vec<String>> = Vec::new();
    let mut seen_any = false;

    for (index, line) in lines.iter().enumerate() {
        let stripped = pytext::strip(line);
        if stripped.is_empty() || stripped.starts_with('#') {
            continue;
        }
        let (keyword, remainder) = match (strip_keyword(stripped, "set"), strip_keyword(stripped, "deactivate")) {
            (Some(rest), _) => ("set", rest),
            (None, Some(rest)) => ("deactivate", rest),
            (None, None) => continue,
        };
        let remainder = remainder.trim_end_matches(';');
        // Reject an unqueried root from the raw text, before tokenising.
        if keyword == "set" && !text_is_queried(remainder) {
            seen_any = true;
            continue;
        }
        let path = tokenize(remainder);
        if path.is_empty() {
            continue;
        }
        if keyword == "deactivate" {
            deactivated.push(path);
            continue;
        }
        seen_any = true;
        if !is_queried(&path) {
            continue;
        }
        statements.push(Statement { path, source_line: stripped, line_number: index + 1, active: true });
    }

    if !deactivated.is_empty() {
        for statement in &mut statements {
            statement.active = !deactivated.iter().any(|prefix| {
                statement.path.len() >= prefix.len() && statement.path.iter().zip(prefix).all(|(a, b)| a == b)
            });
        }
    }
    (statements, seen_any)
}

fn read_braces_format<'a>(lines: &[&'a str]) -> (Vec<Statement<'a>>, bool) {
    let mut statements = Vec::new();
    let mut seen_any = false;
    let mut stack: Vec<Vec<String>> = Vec::new();
    let mut inactive_depth: Option<usize> = None;

    for (index, line) in lines.iter().enumerate() {
        let stripped = pytext::strip(line);
        if stripped.is_empty() || stripped.starts_with('#') || stripped.starts_with("/*") {
            continue;
        }

        if stripped == "}" || stripped == "};" {
            stack.pop();
            if matches!(inactive_depth, Some(depth) if stack.len() <= depth) {
                inactive_depth = None;
            }
            continue;
        }

        // Junos ends every leaf with ';' and opens every block with '{'. A line
        // that does neither is not configuration, so it is skipped rather than
        // guessed at: that is what stops prose from parsing into a confident,
        // entirely fictional baseline.
        let (body, is_block) = if let Some(head) = stripped.strip_suffix('{') {
            (pytext::strip(head), true)
        } else if stripped.ends_with(';') {
            (stripped, false)
        } else {
            continue;
        };

        let marked_inactive = body.starts_with("inactive:");
        let body = if marked_inactive { pytext::strip(&body["inactive:".len()..]) } else { body };
        let body = pytext::strip(body.trim_end_matches(';'));
        if body.is_empty() {
            continue;
        }
        // A leaf inside an unqueried block cannot match any prefix, so drop it
        // before tokenising. Block headers still have to be tokenised, since
        // they build the stack, and a leaf at depth 0 carries its own root.
        if !is_block && !stack.is_empty() && !stack_is_queried(&stack) {
            seen_any = true;
            continue;
        }

        let tokens = tokenize(body);
        if tokens.is_empty() {
            continue;
        }

        if is_block {
            if marked_inactive && inactive_depth.is_none() {
                inactive_depth = Some(stack.len());
            }
            stack.push(tokens);
            seen_any = true;
            // A block header is itself a statement: `services { ssh { ... } }`
            // must record that `system services ssh` exists at all.
            let path: Vec<String> = stack.iter().flatten().cloned().collect();
            if is_queried(&path) {
                statements.push(Statement {
                    path,
                    source_line: stripped,
                    line_number: index + 1,
                    active: inactive_depth.is_none(),
                });
            }
            continue;
        }

        seen_any = true;
        let mut path: Vec<String> = stack.iter().flatten().cloned().collect();
        path.extend(tokens);
        if is_queried(&path) {
            statements.push(Statement {
                path,
                source_line: stripped,
                line_number: index + 1,
                active: inactive_depth.is_none() && !marked_inactive,
            });
        }
    }
    (statements, seen_any)
}

// -- the parsed configuration ---------------------------------------------

struct Config<'a> {
    statements: Vec<Statement<'a>>,
}

impl<'a> Config<'a> {
    fn find(&self, prefix: &[&str]) -> Vec<&Statement<'a>> {
        self.statements.iter().filter(|s| s.active && s.starts_with(prefix)).collect()
    }

    fn first(&self, prefix: &[&str]) -> Option<&Statement<'a>> {
        self.statements.iter().find(|s| s.active && s.starts_with(prefix))
    }

    fn found(value: Value, statement: &Statement) -> Obs {
        Obs::Found { value, line: Some(statement.line_number) }
    }

    /// `system services` is the whole remote-access surface on Junos.
    fn services(&self, baseline: &mut Baseline) {
        let offered: Vec<(&str, &Statement)> = MANAGEMENT_SERVICES
            .iter()
            .filter_map(|service| self.first(&["system", "services", service]).map(|s| (*service, s)))
            .collect();
        let mut transports: Vec<&str> = offered.iter().map(|(name, _)| *name).collect();
        transports.sort();
        let plaintext: Vec<&str> =
            PLAINTEXT_SERVICES.iter().copied().filter(|p| offered.iter().any(|(name, _)| name == p)).collect();
        let statement_for = |wanted: &str| offered.iter().find(|(name, _)| *name == wanted).map(|(_, s)| *s);

        if let Some(worst) = plaintext.first().and_then(|name| statement_for(name)) {
            baseline.insert("telnet_enabled", Self::found(json!(true), worst));
            baseline.insert("vty_transport_input", Self::found(json!(transports), worst));
        } else if let Some(statement) = transports.first().and_then(|name| statement_for(name)) {
            baseline.insert("telnet_enabled", Self::found(json!(false), statement));
            baseline.insert("vty_transport_input", Self::found(json!(transports), statement));
        } else {
            // Junos offers no remote-access service that is not configured.
            baseline.insert("telnet_enabled", Obs::Absent { value: json!(false) });
            baseline.insert("vty_transport_input", Obs::Absent { value: json!([]) });
        }

        self.ssh_version(baseline, statement_for("ssh").is_some());
        let http = match self.first(&["system", "services", "web-management", "http"]) {
            Some(statement) => Self::found(json!(true), statement),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("http_server_enabled", http);
    }

    fn ssh_version(&self, baseline: &mut Baseline, ssh_offered: bool) {
        let observation = match self.first(&["system", "services", "ssh", "protocol-version"]) {
            Some(statement) => {
                let raw = statement.path.len().checked_sub(1).and_then(|i| statement.word(i)).unwrap_or("");
                let value = raw.strip_prefix(['v', 'V']).unwrap_or(raw);
                if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    Self::found(json!(pytext::parse_int(value)), statement)
                } else {
                    Obs::Unknown
                }
            }
            // Either SSH is not enabled, or the enforced version is a release
            // default that the configuration text does not state.
            None => {
                let _ = ssh_offered;
                Obs::Unknown
            }
        };
        baseline.insert("ssh_version", observation);
    }

    /// Worst case across the global setting and every login class; absence is
    /// conclusive, since Junos times out no session unless told to.
    fn idle_timeout(&self, baseline: &mut Baseline) {
        let mut candidates: Vec<(i64, &Statement)> = Vec::new();
        for statement in self.find(&["system", "login"]) {
            let Some(index) = statement.path.iter().position(|token| token == "idle-timeout") else {
                continue;
            };
            let value = statement.word(index + 1).unwrap_or("");
            if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                candidates.push((pytext::parse_int(value).saturating_mul(60), statement));
            }
        }

        let observation = if candidates.is_empty() {
            Obs::Absent { value: json!(0) }
        } else if let Some((seconds, statement)) = candidates.iter().find(|(seconds, _)| *seconds == 0) {
            Self::found(json!(seconds), statement)
        } else {
            // Python's max() keeps the first maximum.
            let mut best = candidates[0];
            for candidate in &candidates[1..] {
                if candidate.0 > best.0 {
                    best = *candidate;
                }
            }
            Self::found(json!(best.0), best.1)
        };
        baseline.insert("vty_exec_timeout_seconds", observation);
    }

    /// Junos has no per-line `access-class`: traffic to the routing engine
    /// arrives via the loopback, so an input filter on lo0 is the restriction.
    fn management_acl(&self, baseline: &mut Baseline) {
        let applied = self.find(&["interfaces", "lo0"]).into_iter().find(|statement| {
            let has = |word: &str| statement.path.iter().any(|token| token == word);
            has("filter") && has("input")
        });
        let observation = match applied {
            Some(statement) => Self::found(json!(true), statement),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("management_acl_applied", observation);
    }

    fn banner(&self, baseline: &mut Baseline) {
        let found = ["message", "announcement"].iter().find_map(|kind| self.first(&["system", "login", kind]));
        let observation = match found {
            Some(statement) => Self::found(json!(true), statement),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("login_banner_present", observation);
    }

    fn credentials(&self, baseline: &mut Baseline) {
        let encrypted = self.first(&["system", "root-authentication", "encrypted-password"]);
        let plaintext = self.first(&["system", "root-authentication", "plain-text-password"]);

        let secret = match encrypted {
            Some(statement) => Self::found(json!(true), statement),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("enable_secret_set", secret);

        // Junos hashes stored credentials and has no `service password-encryption`,
        // so this field is a platform property, recorded with its reasoning.
        let encryption = if let Some(statement) = plaintext {
            Self::found(json!(false), statement)
        } else {
            let hashed = encrypted.or_else(|| {
                self.find(&["system", "login"])
                    .into_iter()
                    .find(|s| s.path.iter().any(|token| token == "encrypted-password"))
            });
            match hashed {
                Some(statement) => Self::found(json!(true), statement),
                None => Obs::Absent { value: json!(true) },
            }
        };
        baseline.insert("password_encryption", encryption);
    }

    /// The one Junos absence the reference refuses to call: the default minimum
    /// length is non-zero and has moved between releases.
    fn password_policy(&self, baseline: &mut Baseline) {
        let observation = match self.first(&["system", "login", "password", "minimum-length"]) {
            Some(statement) => {
                let value = statement.path.len().checked_sub(1).and_then(|i| statement.word(i)).unwrap_or("");
                if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    Self::found(json!(pytext::parse_int(value)), statement)
                } else {
                    Obs::Unknown
                }
            }
            None => Obs::Unknown,
        };
        baseline.insert("password_min_length", observation);
    }

    fn aaa(&self, baseline: &mut Baseline) {
        let order = self
            .find(&["system", "authentication-order"])
            .into_iter()
            .find(|s| s.path.iter().any(|token| token == "radius" || token == "tacplus"));
        let mut servers = self.find(&["system", "radius-server"]);
        servers.extend(self.find(&["system", "tacplus-server"]));

        let observation = if let Some(statement) = order {
            Self::found(json!(true), statement)
        } else if let Some(statement) = servers.first() {
            Self::found(json!(true), statement)
        } else {
            Obs::Absent { value: json!(false) }
        };
        baseline.insert("aaa_enabled", observation);
    }

    fn snmp(&self, baseline: &mut Baseline) {
        let communities = self.find(&["snmp", "community"]);
        let observation = match communities.first() {
            Some(first) => Self::found(Value::Array(collect_communities(&communities)), first),
            // Both remaining cases (SNMPv3-only, or no SNMP at all) are conclusive.
            None => Obs::Absent { value: json!([]) },
        };
        baseline.insert("snmp_communities", observation);
    }

    fn logging(&self, baseline: &mut Baseline) {
        let hosts_statements = self.find(&["system", "syslog", "host"]);
        let files = self.find(&["system", "syslog", "file"]);

        let mut hosts: Vec<&str> =
            hosts_statements.iter().filter_map(|s| s.word(3)).collect();
        hosts.sort();
        hosts.dedup();

        let hosts_observation = match hosts_statements.first() {
            Some(first) => Self::found(json!(hosts), first),
            None => Obs::Absent { value: json!([]) },
        };
        baseline.insert("logging_hosts", hosts_observation);

        let buffered = match files.first() {
            Some(first) => Self::found(json!(true), first),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("logging_buffered", buffered);

        let enabled = match hosts_statements.first().or_else(|| files.first()) {
            Some(statement) => Self::found(json!(true), statement),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("logging_enabled", enabled);
    }

    fn ntp(&self, baseline: &mut Baseline) {
        let servers = self.find(&["system", "ntp", "server"]);
        let observation = match servers.first() {
            Some(first) => {
                let mut addresses: Vec<&str> =
                    servers.iter().filter_map(|s| s.word(3)).collect();
                addresses.sort();
                addresses.dedup();
                Self::found(json!(addresses), first)
            }
            None => Obs::Absent { value: json!([]) },
        };
        baseline.insert("ntp_servers", observation);
    }
}

/// `snmp community <name> ...` may span several statements; group them by name.
fn collect_communities(statements: &[&Statement]) -> Vec<Value> {
    let mut ordered: Vec<&str> = Vec::new();
    let mut attributes: Vec<(&str, usize, Option<String>, Option<String>, Option<String>)> = Vec::new();

    for statement in statements {
        let Some(name) = statement.word(2) else { continue };
        let index = match ordered.iter().position(|seen| *seen == name) {
            Some(index) => index,
            None => {
                ordered.push(name);
                attributes.push((statement.source_line, statement.line_number, None, None, None));
                ordered.len() - 1
            }
        };
        let (Some(key), Some(value)) = (statement.word(3), statement.word(4)) else { continue };
        match key {
            "authorization" => attributes[index].2 = Some(if value.contains("write") { "rw".into() } else { "ro".into() }),
            "clients" => attributes[index].3 = Some(value.into()),
            "view" => attributes[index].4 = Some(value.into()),
            _ => {}
        }
    }

    ordered
        .iter()
        .zip(&attributes)
        .map(|(name, (source_line, line_number, access, acl, view))| {
            json!({
                "name": name,
                "access": access,
                "acl": acl,
                "view": view,
                "source_line": source_line,
                "line_number": line_number,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SET_FORMAT: &str = "set system host-name r1\n\
set system services telnet\n\
set system services ssh\n\
set system login idle-timeout 5\n\
set system login message \"Authorized use only\"\n\
set snmp community public authorization read-only\n\
set system syslog host 10.0.0.1 any\n\
set system ntp server 10.1.1.1\n\
deactivate system services telnet\n";

    const BRACES_FORMAT: &str = "system {\n\
    host-name r1;\n\
    services {\n\
        ssh;\n\
        inactive: telnet;\n\
    }\n\
    login {\n\
        idle-timeout 0;\n\
    }\n\
}\n\
interfaces {\n\
    lo0 {\n\
        unit 0 {\n\
            family inet {\n\
                filter {\n\
                    input protect-re;\n\
                }\n\
            }\n\
        }\n\
    }\n\
}\n";

    #[test]
    fn set_format_honours_deactivate() {
        let b = parse(SET_FORMAT).unwrap();
        // telnet is configured but deactivated, so it is not offered.
        assert_eq!(b["telnet_enabled"].value(), &json!(false));
        assert_eq!(b["vty_transport_input"].value(), &json!(["ssh"]));
        assert_eq!(b["vty_exec_timeout_seconds"].value(), &json!(300));
        assert_eq!(b["login_banner_present"].value(), &json!(true));
        assert_eq!(b["snmp_communities"].value()[0]["access"], json!("ro"));
        assert_eq!(b["logging_hosts"].value(), &json!(["10.0.0.1"]));
        assert_eq!(b["ntp_servers"].value(), &json!(["10.1.1.1"]));
        assert_eq!(b["management_acl_applied"].value(), &json!(false));
    }

    #[test]
    fn braces_format_honours_inactive_and_paths() {
        let b = parse(BRACES_FORMAT).unwrap();
        assert_eq!(b["telnet_enabled"].value(), &json!(false));
        assert_eq!(b["vty_transport_input"].value(), &json!(["ssh"]));
        assert_eq!(b["vty_exec_timeout_seconds"].value(), &json!(0));
        assert_eq!(b["management_acl_applied"].value(), &json!(true));
        // Release-dependent defaults stay unknown rather than being guessed.
        assert_eq!(b["ssh_version"], Obs::Unknown);
        assert_eq!(b["password_min_length"], Obs::Unknown);
    }

    #[test]
    fn empty_or_unparseable_input_is_an_error() {
        assert!(parse("   \n").is_err());
        assert!(parse("this is prose, not configuration\n").is_err());
    }
}
