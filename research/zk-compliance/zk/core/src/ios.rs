//! Deterministic Cisco IOS parser: a port of `auditor/parsers/cisco_ios.py`,
//! restricted to the sixteen fields the CIS IOS rule pack reads.
//!
//! The proof certifies *this* code, so it must say what the reference says. The
//! reference parses with ciscoconfparse2, whose behaviour is reproduced here:
//!
//! * Lines come from `str.splitlines()`; line numbers are 1-based indices into
//!   that list, blank lines included.
//! * A line's parent is the nearest earlier *config* line (not blank, not a `!`
//!   comment) with strictly smaller indent. Blank lines and comments therefore
//!   never end a block. Tabs count as one character of indent.
//! * Banner bodies are ordinary lines for this purpose: text inside a banner that
//!   looks like `line vty ...` is parsed as a VTY block by the reference too.
//! * A line starting `macro name ` with no later `@` line makes ciscoconfparse2
//!   raise, so it is a parse error here.
//! * Searches run over every line at any indent, with `(?i)` patterns anchored at
//!   line start.
//!
//! Absence policy (CONCLUSIVE vs AMBIGUOUS) is the reference's, per setting; see
//! the module docstring of `cisco_ios.py`.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use serde_json::{json, Value};

use crate::model::{Baseline, Obs};
use crate::pytext::{self, Cursor};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError(pub String);

/// Transports that carry credentials and session data in cleartext.
const PLAINTEXT_TRANSPORTS: [&str; 6] = ["telnet", "rlogin", "lat", "pad", "udptn", "acercon"];
/// `transport input all` expands to every transport, plaintext included.
const TRANSPORT_ALL_EXPANSION: [&str; 7] = ["telnet", "ssh", "rlogin", "lat", "pad", "udptn", "acercon"];
/// Keywords after `logging` that are settings, not destinations.
/// Order matters as in the regex alternation: each is tried, then `\b` checked.
const LOGGING_NON_HOST_KEYWORDS: [&str; 30] = [
    "on", "buffered", "trap", "console", "monitor", "facility", "source-interface", "origin-id",
    "rate-limit", "persistent", "discriminator", "userinfo", "message-counter", "history", "count",
    "queue-limit", "server-arp", "snmp-trap", "synchronous", "enable", "delimiter", "esm",
    "exception", "filter", "immediate", "policy-firewall", "reload", "dmvpn", "event-log", "purge",
];

/// Fields this parser answers; everything else is the reference's "unsupported".
pub const FIELDS: [&str; 16] = [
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

/// Parse one IOS running-config into the baseline the rule pack reads.
pub fn parse(config_text: &str) -> Result<Baseline, ParseError> {
    parse_profiled(config_text, &|_| {})
}

/// [`parse`], calling `mark` as each stage ends so the guest can attribute
/// cycles to it (RQ6). `mark` has no effect on the result.
pub fn parse_profiled(config_text: &str, mark: &dyn Fn(&'static str)) -> Result<Baseline, ParseError> {
    let config = Config::new(config_text)?;
    mark("parse:index");
    let mut baseline = Baseline::new();
    config.vty(&mut baseline);
    mark("parse:vty");
    config.ssh(&mut baseline)?;
    config.http(&mut baseline);
    config.banner(&mut baseline);
    config.credentials(&mut baseline)?;
    config.aaa(&mut baseline);
    mark("parse:settings");
    config.snmp(&mut baseline);
    config.logging(&mut baseline);
    config.ntp(&mut baseline);
    mark("parse:snmp-log-ntp");
    Ok(baseline)
}

// -- line patterns ---------------------------------------------------------
//
// Each function is one regex from cisco_ios.py, named after what it matches.

/// `^\s*<literal>`, returning the cursor just after the literal.
fn keyword<'t>(text: &'t str, literal: &str) -> Option<Cursor<'t>> {
    let mut cursor = Cursor::new(text);
    cursor.ws0();
    cursor.lit(literal).then_some(cursor)
}

/// `^\s*<literal>\b`
fn keyword_b(text: &str, literal: &str) -> bool {
    keyword(text, literal).map_or(false, |c| c.boundary())
}

/// `^\s*<literal>\s*$`
fn keyword_eol(text: &str, literal: &str) -> bool {
    keyword(text, literal).map_or(false, |c| c.end_ws())
}

/// `^\s*(no\s+)?<literal>\s*$`, returning whether it matched.
fn toggle_line(text: &str, literal: &str) -> bool {
    let mut cursor = Cursor::new(text);
    cursor.ws0();
    let start = cursor.save();
    if cursor.lit("no") && cursor.ws1() && cursor.lit(literal) && cursor.end_ws() {
        return true;
    }
    cursor.restore(start);
    cursor.lit(literal) && cursor.end_ws()
}

/// `_toggle`'s value: enabled unless the stripped, lowered line starts `"no "`.
fn toggle_enabled(text: &str) -> bool {
    !pytext::lower(pytext::strip(text)).starts_with("no ")
}

/// `^\s*exec-timeout\s+(\d+)(?:\s+(\d+))?\s*$` -> minutes * 60 + seconds.
fn exec_timeout_seconds(text: &str) -> Option<i64> {
    let mut cursor = keyword(text, "exec-timeout")?;
    if !cursor.ws1() {
        return None;
    }
    let minutes = pytext::parse_int(cursor.digits1()?);
    let after_minutes = cursor.save();
    if cursor.ws1() {
        if let Some(seconds) = cursor.digits1() {
            if cursor.end_ws() {
                return Some(minutes.saturating_mul(60).saturating_add(pytext::parse_int(seconds)));
            }
        }
    }
    cursor.restore(after_minutes);
    cursor.end_ws().then_some(minutes.saturating_mul(60))
}

/// `^\s*access-class\s+\S+\s+in\b`
fn is_inbound_access_class(text: &str) -> bool {
    let Some(mut cursor) = keyword(text, "access-class") else {
        return false;
    };
    cursor.ws1() && cursor.nonws1() && cursor.ws1() && cursor.lit("in") && cursor.boundary()
}

/// `^\s*<literal>\s+\d` (a keyword followed by a number).
fn keyword_then_digit(text: &str, literal: &str) -> bool {
    keyword(text, literal).map_or(false, |mut c| c.ws1() && c.digit())
}

/// `^\s*banner\s+(login|motd|exec)\b`
fn is_login_banner(text: &str) -> bool {
    let Some(mut cursor) = keyword(text, "banner") else {
        return false;
    };
    if !cursor.ws1() {
        return false;
    }
    let start = cursor.save();
    ["login", "motd", "exec"].iter().any(|kind| {
        cursor.restore(start);
        cursor.lit(kind) && cursor.boundary()
    })
}

/// `^\s*logging\s+\S+`
fn is_logging_candidate(text: &str) -> bool {
    keyword(text, "logging").map_or(false, |mut c| c.ws1() && c.nonws1())
}

/// `^\s*logging\s+(?:on|buffered|...)\b`: a logging *setting*, not a destination.
fn is_logging_setting(text: &str) -> bool {
    let Some(mut cursor) = keyword(text, "logging") else {
        return false;
    };
    if !cursor.ws1() {
        return false;
    }
    let start = cursor.save();
    LOGGING_NON_HOST_KEYWORDS.iter().any(|kw| {
        cursor.restore(start);
        cursor.lit(kw) && cursor.boundary()
    })
}

// -- the parsed configuration ----------------------------------------------

struct Config<'a> {
    lines: Vec<&'a str>,
    /// Direct config-line children of each line (empty for non-config lines).
    children: Vec<Vec<usize>>,
    /// Config lines grouped by the letter their first non-blank character
    /// matches under `(?i)` (see [`pytext::letter_key`]), in line order.
    ///
    /// Every search pattern is `^\s*<literal>` with a literal starting with a
    /// letter, so a line can only match if its first non-blank character
    /// matches that letter. Searching one bucket instead of every line is the
    /// main parser saving (RQ6) and changes no result.
    buckets: [Vec<usize>; 26],
}

impl<'a> Config<'a> {
    fn new(text: &'a str) -> Result<Self, ParseError> {
        if pytext::strip(text).is_empty() {
            return Err(ParseError("Configuration is empty.".to_string()));
        }
        let lines = pytext::splitlines(text);
        check_macros(&lines)?;

        // Nearest earlier config line with a smaller indent, via a stack of
        // config lines with strictly increasing indents. Comment children are
        // not tracked: no pattern that reads children can match a comment.
        let mut children = vec![Vec::new(); lines.len()];
        let mut buckets: [Vec<usize>; 26] = Default::default();
        let mut stack: Vec<(usize, usize)> = Vec::new(); // (indent, line index)
        for (index, line) in lines.iter().enumerate() {
            let body = pytext::lstrip(line);
            if body.is_empty() || body.starts_with('!') {
                continue;
            }
            if let Some(letter) = pytext::letter_key(body) {
                buckets[letter].push(index);
            }
            let indent = pytext::indent(line);
            while matches!(stack.last(), Some(&(depth, _)) if depth >= indent) {
                stack.pop();
            }
            if indent > 0 {
                if let Some(&(_, parent)) = stack.last() {
                    children[parent].push(index);
                }
            }
            stack.push((indent, index));
        }
        Ok(Config { lines, children, buckets })
    }

    /// Lines, in order, whose first character matches one of `letters`
    /// (lowercase ASCII) and that satisfy `pattern`.
    fn find(&self, letters: &str, pattern: impl Fn(&str) -> bool) -> Vec<usize> {
        let mut hits: Vec<usize> = letters
            .bytes()
            .flat_map(|letter| self.buckets[usize::from(letter - b'a')].iter().copied())
            .filter(|&i| pattern(self.lines[i]))
            .collect();
        if letters.len() > 1 {
            hits.sort_unstable();
        }
        hits
    }

    /// The first matching line: buckets are disjoint and each is in line order,
    /// so it is the smallest of each bucket's first match (no merge needed).
    fn first(&self, letters: &str, pattern: impl Fn(&str) -> bool) -> Option<usize> {
        letters
            .bytes()
            .filter_map(|letter| {
                self.buckets[usize::from(letter - b'a')].iter().copied().find(|&i| pattern(self.lines[i]))
            })
            .min()
    }

    fn found(value: Value, index: usize) -> Obs {
        Obs::Found { value, line: Some(index + 1) }
    }

    /// Worst-case view of remote-admin access across every `line vty` block.
    fn vty(&self, baseline: &mut Baseline) {
        let blocks = self.find("l", |t| keyword_b(t, "line vty"));
        if blocks.is_empty() {
            for field in ["telnet_enabled", "vty_transport_input", "vty_exec_timeout_seconds", "management_acl_applied"] {
                baseline.insert(field, Obs::Unknown);
            }
            return;
        }

        let mut transports: Vec<(String, usize)> = Vec::new(); // first occurrence of each transport
        let mut timeouts: Vec<(i64, usize)> = Vec::new();
        let mut access_classes: Vec<usize> = Vec::new();
        let (mut without_transport, mut without_timeout, mut without_access_class) = (0, 0, 0);

        for &block in &blocks {
            let kids = &self.children[block];

            let transport_lines: Vec<usize> =
                kids.iter().copied().filter(|&k| keyword_b(self.lines[k], "transport input")).collect();
            if transport_lines.is_empty() {
                without_transport += 1;
            }
            for k in transport_lines {
                for token in pytext::split(self.lines[k]).into_iter().skip(2) {
                    let token = pytext::lower(token);
                    let expanded: Vec<String> = match token.as_str() {
                        "none" => Vec::new(),
                        "all" => TRANSPORT_ALL_EXPANSION.iter().map(|t| t.to_string()).collect(),
                        _ => vec![token],
                    };
                    for transport in expanded {
                        if !transports.iter().any(|(seen, _)| *seen == transport) {
                            transports.push((transport, k));
                        }
                    }
                }
            }

            let timeout_lines: Vec<usize> =
                kids.iter().copied().filter(|&k| keyword_b(self.lines[k], "exec-timeout")).collect();
            if timeout_lines.is_empty() {
                without_timeout += 1;
            }
            for k in timeout_lines {
                if let Some(seconds) = exec_timeout_seconds(self.lines[k]) {
                    timeouts.push((seconds, k));
                }
            }

            let acl_lines: Vec<usize> =
                kids.iter().copied().filter(|&k| is_inbound_access_class(self.lines[k])).collect();
            if acl_lines.is_empty() {
                without_access_class += 1;
            }
            access_classes.extend(acl_lines);
        }

        // -- transports: positive evidence of cleartext is conclusive --------
        let mut found: Vec<String> = transports.iter().map(|(t, _)| t.clone()).collect();
        found.sort();
        let mut plaintext: Vec<&(String, usize)> =
            transports.iter().filter(|(t, _)| PLAINTEXT_TRANSPORTS.contains(&t.as_str())).collect();
        plaintext.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some(worst) = plaintext.iter().min_by_key(|(t, line)| (*line, t != "telnet")) {
            baseline.insert("telnet_enabled", Self::found(json!(true), worst.1));
            baseline.insert("vty_transport_input", Self::found(json!(found), worst.1));
        } else if without_transport > 0 {
            baseline.insert("telnet_enabled", Obs::Unknown);
            baseline.insert("vty_transport_input", Obs::Unknown);
        } else {
            let line = found
                .first()
                .and_then(|first| transports.iter().find(|(t, _)| t == first))
                .map(|(_, k)| k + 1);
            baseline.insert("telnet_enabled", Obs::Found { value: json!(false), line });
            baseline.insert("vty_transport_input", Obs::Found { value: json!(found), line });
        }

        // -- idle timeout: worst case is the longest (0 = never) -------------
        let timeout = if let Some(&(seconds, k)) = timeouts.iter().find(|(s, _)| *s == 0) {
            Self::found(json!(seconds), k)
        } else if without_timeout > 0 || timeouts.is_empty() {
            Obs::Unknown
        } else {
            // First maximum, as Python's max() returns.
            let mut best = timeouts[0];
            for &candidate in &timeouts[1..] {
                if candidate.0 > best.0 {
                    best = candidate;
                }
            }
            Self::found(json!(best.0), best.1)
        };
        baseline.insert("vty_exec_timeout_seconds", timeout);

        // -- management ACL: one unrestricted block leaves the device open ---
        let acl = if without_access_class > 0 {
            Obs::Absent { value: json!(false) }
        } else {
            Self::found(json!(true), access_classes[0])
        };
        baseline.insert("management_acl_applied", acl);
    }

    fn ssh(&self, baseline: &mut Baseline) -> Result<(), ParseError> {
        let observation = match self.first("i", |t| keyword_then_digit(t, "ip ssh version")) {
            Some(k) => {
                let version = pytext::trailing_int(self.lines[k])
                    .ok_or_else(|| ParseError("'ip ssh version' line does not end in a number".to_string()))?;
                Self::found(json!(version), k)
            }
            None => Obs::Unknown,
        };
        baseline.insert("ssh_version", observation);
        Ok(())
    }

    fn http(&self, baseline: &mut Baseline) {
        let observation = match self.first("in", |t| toggle_line(t, "ip http server")) {
            Some(k) => Self::found(json!(toggle_enabled(self.lines[k])), k),
            None => Obs::Unknown,
        };
        baseline.insert("http_server_enabled", observation);
    }

    fn banner(&self, baseline: &mut Baseline) {
        let observation = match self.first("b", is_login_banner) {
            Some(k) => Self::found(json!(true), k),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("login_banner_present", observation);
    }

    fn credentials(&self, baseline: &mut Baseline) -> Result<(), ParseError> {
        let secret = match self.first("e", |t| keyword_b(t, "enable secret")) {
            Some(k) => Self::found(json!(true), k),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("enable_secret_set", secret);

        let encryption = match self.first("ns", |t| toggle_line(t, "service password-encryption")) {
            Some(k) => Self::found(json!(toggle_enabled(self.lines[k])), k),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("password_encryption", encryption);

        let min_length = match self.first("s", |t| keyword_then_digit(t, "security passwords min-length")) {
            Some(k) => {
                let length = pytext::trailing_int(self.lines[k])
                    .ok_or_else(|| ParseError("'security passwords min-length' line does not end in a number".to_string()))?;
                Self::found(json!(length), k)
            }
            None => Obs::Absent { value: json!(0) },
        };
        baseline.insert("password_min_length", min_length);
        Ok(())
    }

    fn aaa(&self, baseline: &mut Baseline) {
        let observation = match self.first("a", |t| keyword_eol(t, "aaa new-model")) {
            Some(k) => Self::found(json!(true), k),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("aaa_enabled", observation);
    }

    fn snmp(&self, baseline: &mut Baseline) {
        let objects = self.find("s", |t| keyword_b(t, "snmp-server community"));
        let observation = match objects.first() {
            Some(&first) => {
                let communities: Vec<Value> = objects.iter().map(|&k| self.community(k)).collect();
                Self::found(Value::Array(communities), first)
            }
            // Both reference branches (SNMPv3-only, or no SNMP at all) are conclusive.
            None => Obs::Absent { value: json!([]) },
        };
        baseline.insert("snmp_communities", observation);
    }

    /// `snmp-server community <string> [view <v>] [RO|RW] [<acl>]`
    fn community(&self, k: usize) -> Value {
        let text = self.lines[k];
        let tokens = pytext::split(text);
        let tokens = tokens.get(2..).unwrap_or(&[]);
        let name = tokens.first().copied().unwrap_or("");
        let (mut access, mut acl, mut view): (Option<String>, Option<&str>, Option<&str>) = (None, None, None);
        let mut index = 1;
        while index < tokens.len() {
            let lowered = pytext::lower(tokens[index]);
            if lowered == "view" && index + 1 < tokens.len() {
                view = Some(tokens[index + 1]);
                index += 2;
                continue;
            }
            if lowered == "ro" || lowered == "rw" {
                access = Some(lowered);
            } else if lowered == "ipv6" && index + 1 < tokens.len() {
                acl = Some(tokens[index + 1]);
                index += 2;
                continue;
            } else {
                acl = Some(tokens[index]);
            }
            index += 1;
        }
        json!({
            "name": name,
            "access": access,
            "acl": acl,
            "view": view,
            "source_line": pytext::strip(text),
            "line_number": k + 1,
        })
    }

    fn logging(&self, baseline: &mut Baseline) {
        let disabled = self.first("n", |t| keyword_eol(t, "no logging on"));
        let host_objects: Vec<usize> =
            self.find("l", |t| is_logging_candidate(t) && !is_logging_setting(t));
        let buffered = self.first("l", |t| keyword_b(t, "logging buffered"));

        let mut hosts: Vec<&str> = Vec::new();
        for &k in &host_objects {
            let tokens = pytext::split(self.lines[k]);
            let host = if tokens.len() > 2 && pytext::lower(tokens[1]) == "host" { tokens[2] } else { tokens[1] };
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }

        let hosts_observation = if hosts.is_empty() {
            Obs::Absent { value: json!([]) }
        } else {
            Self::found(json!(hosts), host_objects[0])
        };
        baseline.insert("logging_hosts", hosts_observation);

        let buffered_observation = match buffered {
            Some(k) => Self::found(json!(true), k),
            None => Obs::Absent { value: json!(false) },
        };
        baseline.insert("logging_buffered", buffered_observation);

        let enabled = if let Some(k) = disabled {
            Self::found(json!(false), k)
        } else if !hosts.is_empty() {
            Self::found(json!(true), host_objects[0])
        } else if let Some(k) = buffered {
            Self::found(json!(true), k)
        } else {
            Obs::Absent { value: json!(false) }
        };
        baseline.insert("logging_enabled", enabled);
    }

    fn ntp(&self, baseline: &mut Baseline) {
        let servers = self.find("n", |t| keyword_b(t, "ntp server"));
        let Some(&first) = servers.first() else {
            baseline.insert("ntp_servers", Obs::Absent { value: json!([]) });
            return;
        };
        let mut addresses: Vec<&str> = Vec::new();
        for &k in &servers {
            let tokens = pytext::split(self.lines[k]);
            let mut tokens = tokens.get(2..).unwrap_or(&[]);
            // `ntp server [vrf NAME] <host> [key N] [prefer] ...`
            if tokens.first() == Some(&"vrf") {
                tokens = tokens.get(2..).unwrap_or(&[]);
            }
            if let Some(&address) = tokens.first() {
                addresses.push(address);
            }
        }
        addresses.sort();
        addresses.dedup();
        baseline.insert("ntp_servers", Self::found(json!(addresses), first));
    }
}

/// ciscoconfparse2 walks forward from each `macro name ` line to its `@`
/// terminator and raises IndexError when there is none.
fn check_macros(lines: &[&str]) -> Result<(), ParseError> {
    for (index, line) in lines.iter().enumerate() {
        if line.starts_with("macro name ") && !lines[index + 1..].iter().any(|l| pytext::rstrip(l) == "@") {
            return Err(ParseError("unterminated 'macro name' block".to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const INSECURE: &str = "hostname R1\n\
line vty 0 4\n transport input telnet ssh\n exec-timeout 0 0\n!\n\
snmp-server community public RW\nlogging 10.0.0.1\nntp server vrf MGMT 10.1.1.1\n";

    #[test]
    fn insecure_config_is_read_worst_case() {
        let b = parse(INSECURE).unwrap();
        assert_eq!(b["telnet_enabled"], Obs::Found { value: json!(true), line: Some(3) });
        assert_eq!(b["vty_transport_input"].value(), &json!(["ssh", "telnet"]));
        assert_eq!(b["vty_exec_timeout_seconds"], Obs::Found { value: json!(0), line: Some(4) });
        assert_eq!(b["management_acl_applied"], Obs::Absent { value: json!(false) });
        assert_eq!(b["ssh_version"], Obs::Unknown);
        assert_eq!(b["snmp_communities"].value()[0]["access"], json!("rw"));
        assert_eq!(b["logging_hosts"].value(), &json!(["10.0.0.1"]));
        assert_eq!(b["ntp_servers"].value(), &json!(["10.1.1.1"]));
    }

    #[test]
    fn blank_lines_and_comments_do_not_end_a_block() {
        let b = parse("line vty 0 4\n transport input ssh\n\n!\n exec-timeout 5 0\n access-class 10 in\n").unwrap();
        assert_eq!(b["vty_exec_timeout_seconds"].value(), &json!(300));
        assert_eq!(b["management_acl_applied"].value(), &json!(true));
    }

    #[test]
    fn unterminated_macro_is_an_error() {
        assert!(parse("macro name X\n foo\n").is_err());
        assert!(parse("macro name X\n foo\n@\n").is_ok());
    }
}
