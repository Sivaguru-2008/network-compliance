"""RQ5: compliance-sensitive mutation testing.

The differential corpus asks whether two implementations agree. This asks a
different and more security-relevant question: when a configuration is changed
in a way that genuinely weakens (or genuinely hardens) a control, does the
auditor move the verdict in the right direction, and does any weakening still
come out as PASS?

For every real production configuration and every control, we apply a targeted
edit drawn from the control's own semantics:

* a *weakening* edit when the control currently passes or is unresolved --
  expected to produce FAIL;
* a *hardening* edit when it currently fails or is unresolved -- expected to
  produce PASS.

We then record the transition for the targeted control, any collateral change to
other controls, and in particular any **false PASS**: a weakened configuration
that the auditor still reports as compliant. That is the error class a
compliance proof must never make, because a cryptographically certified false
PASS is worse than no attestation at all.

Mutants are also written to disk so the same corpus can be pushed through the
differential harness, which checks that the in-proof auditor agrees with the
reference on precisely these security-relevant inputs.

Run from the repository root:
    python research/zk-compliance/analysis/mutation_test.py --platform cisco_ios
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
REFERENCE = HERE.parent / "reference"
RESULTS = HERE.parent / "results"
sys.path.insert(0, str(REPO_ROOT))

from auditor.engine.evaluator import ComplianceEngine  # noqa: E402
from auditor.pipeline import select_parser  # noqa: E402
from auditor.rules.loader import load_framework  # noqa: E402

WEAKEN, HARDEN = "weaken", "harden"


# -- Junos braces-format editing -------------------------------------------
#
# Junos configurations come in two formats and the parser picks one for the
# whole file: a single `set` line appearing in a braces configuration switches
# the interpretation of the entire document. Appending `set` lines to a braces
# configuration is therefore not a targeted mutation at all -- it rewrites the
# meaning of everything. Real Internet2 configurations are braces-format, so
# mutations for them are applied structurally, inside the block they belong to.


def _block_path(stack):
    return [token for header in stack for token in header]


def _flat(path):
    """Flatten a path of segments ("system", "unit 0") into parser tokens."""
    return [token for segment in path for token in segment.split()]


def _walk(text):
    """Yield (index, line, stack_before, is_header, is_close) over a braces file."""
    stack = []
    for index, line in enumerate(text.splitlines(keepends=True)):
        stripped = line.strip()
        if stripped in ("}", "};"):
            yield index, line, list(stack), False, True
            if stack:
                stack.pop()
            continue
        if stripped.endswith("{"):
            header = stripped[:-1].strip().split()
            yield index, line, list(stack), True, False
            stack.append(header)
            continue
        yield index, line, list(stack), False, False


def braces_insert(path, *new_lines):
    """Insert lines inside the block at `path`, creating the block if absent.

    When the path does not exist the whole chain is appended as a nested block
    at top level. That is still braces format, so the statements are added
    without changing how the rest of the file is read.
    """
    want = _flat(path)

    def apply(text):
        lines = text.splitlines(keepends=True)
        depth_of_path = None
        for index, line, stack, is_header, is_close in _walk(text):
            if is_close and depth_of_path is not None and len(stack) == depth_of_path:
                indent = " " * (4 * depth_of_path)
                body = "".join(f"{indent}{extra}\n" for extra in new_lines)
                return "".join(lines[:index]) + body + "".join(lines[index:])
            if is_header:
                candidate = _block_path(stack + [line.strip()[:-1].strip().split()])
                if candidate == want:
                    depth_of_path = len(stack) + 1
        body = list(new_lines)
        for segment in reversed(path):
            body = [f"{segment} {{"] + [f"    {inner}" for inner in body] + ["}"]
        return text.rstrip("\n") + "\n" + "\n".join(body) + "\n"

    return apply


def braces_drop_leaf(path, pattern):
    """Delete leaf lines matching `pattern` inside the block at `path`."""
    regex = re.compile(pattern, re.I)
    want = _flat(path)

    def apply(text):
        out = []
        for _, line, stack, is_header, is_close in _walk(text):
            inside = _block_path(stack)[: len(want)] == want
            if inside and not is_header and not is_close and regex.match(line.strip()):
                continue
            out.append(line)
        return "".join(out)

    return apply


def braces_drop_block(path):
    """Delete the whole block at `path`, header through closing brace."""
    want = _flat(path)

    def apply(text):
        lines = text.splitlines(keepends=True)
        start = end = None
        depth = None
        for index, line, stack, is_header, is_close in _walk(text):
            if is_header and start is None:
                candidate = _block_path(stack + [line.strip()[:-1].strip().split()])
                if candidate == want:
                    start, depth = index, len(stack)
            elif is_close and start is not None and end is None and len(stack) == depth + 1:
                end = index + 1
        if start is None or end is None:
            return text
        return "".join(lines[:start]) + "".join(lines[end:])

    return apply


def compose(*edits):
    """Apply several edits in order, as one mutation."""

    def apply(text):
        for edit in edits:
            text = edit(text)
        return text

    return apply


def braces_drop_all(prefix, name):
    """Delete every block named `name` anywhere under `prefix`."""
    want = _flat(prefix)

    def apply(text):
        out, skip_depth = [], None
        for _, line, stack, is_header, is_close in _walk(text):
            if skip_depth is not None:
                if is_close and len(stack) == skip_depth + 1:
                    skip_depth = None
                continue
            if is_header and _block_path(stack)[: len(want)] == want:
                if line.strip()[:-1].strip().split()[:1] == [name]:
                    skip_depth = len(stack)
                    continue
            out.append(line)
        return "".join(out)

    return apply


def replace_leaf(path, pattern, *new_lines):
    """Overwrite a leaf rather than adding a second one.

    Junos keeps one value per leaf: a configuration cannot hold both
    `protocol-version v1` and `protocol-version v2`. Appending the weaker value
    beside the stronger one would not be a configuration any device could be
    in, and the auditor would read the first.
    """
    return compose(braces_drop_leaf(path, pattern), braces_insert(path, *new_lines))


def for_format(set_edit, braces_edit):
    """Pick the edit that matches the configuration's own format."""

    def apply(text):
        is_set = any(re.match(r"^\s*(set|deactivate)\s+\S", line) for line in text.splitlines())
        edit = set_edit if is_set else braces_edit
        return edit(text) if edit is not None else text

    return apply


def append(*lines):
    """Add lines at the end of the configuration (top level)."""
    return lambda text: text.rstrip("\n") + "\n" + "\n".join(lines) + "\n"


def drop(pattern):
    """Delete every line matching a pattern."""
    regex = re.compile(pattern, re.I)
    return lambda text: "".join(line for line in text.splitlines(keepends=True) if not regex.match(line))


def under_vty(*lines):
    """Insert lines into the first `line vty` block (IOS).

    If the configuration has no VTY block the edit does not apply, and the case
    is skipped. Synthesising a block would change several controls at once and
    confound the measurement of the targeted one.
    """

    def apply(text):
        out, inserted = [], False
        for line in text.splitlines(keepends=True):
            out.append(line)
            if not inserted and re.match(r"(?i)^\s*line vty\b", line):
                out.extend(f" {extra}\n" for extra in lines)
                inserted = True
        return "".join(out) if inserted else text

    return apply


#: control -> (class, weakening edit, hardening edit). Every edit is derived
#: from the control's own meaning, not from the parser's implementation.
IOS_MUTATIONS = {
    "CIS-IOS-1.1.1": ("aaa", drop(r"\s*aaa new-model"), append("aaa new-model")),
    "CIS-IOS-1.2.2": ("mgmt-transport", under_vty("transport input telnet"), None),
    "CIS-IOS-1.2.9": ("idle-timeout", under_vty("exec-timeout 0 0"), None),
    "CIS-IOS-1.2-VTY-ACCESS-CLASS": ("mgmt-acl", drop(r"\s*access-class\b"), None),
    "CIS-IOS-1.4.1-1.4.2": (
        "credentials",
        drop(r"\s*(enable secret|service password-encryption)\b"),
        append("enable secret 5 $1$abcd$0123456789", "service password-encryption"),
    ),
    "CIS-IOS-1.5.2-1.5.3": ("snmp-default", append("snmp-server community public RO"), None),
    "CIS-IOS-1.5-SNMP-NO-WRITE": ("snmp-write", append("snmp-server community s3cr3t RW"), None),
    "CIS-IOS-1.6-LOGIN-BANNER": ("banner", drop(r"\s*banner\b"), append("banner motd ^C Authorized use only ^C")),
    "CIS-IOS-1.1-PASSWORD-MIN-LENGTH": (
        "password-policy",
        drop(r"\s*security passwords min-length\b"),
        append("security passwords min-length 12"),
    ),
    "CIS-IOS-2.1-HTTP-SERVER": ("mgmt-http", append("ip http server"), append("no ip http server")),
    "CIS-IOS-2.1.1.6": ("ssh-version", append("ip ssh version 1"), append("ip ssh version 2")),
    "CIS-IOS-2.2.2-2.2.4": (
        "logging",
        drop(r"\s*logging\b"),
        append("logging host 192.0.2.10", "logging buffered 64000"),
    ),
    "CIS-IOS-2.3-NTP-CONFIGURED": ("ntp", drop(r"\s*ntp server\b"), append("ntp server 192.0.2.20")),
}

#: Junos mutations are declared twice: once as `set` lines, once as structural
#: edits to a braces configuration. `for_format` picks the one matching the
#: input, because mixing the two changes how the parser reads the entire file.
JUNOS_MUTATIONS = {
    "CIS-JUNOS-AAA-CENTRALISED": (
        "aaa",
        for_format(
            drop(r"set system (authentication-order|radius-server|tacplus-server)\b"),
            compose(
                braces_drop_leaf(("system",), r"authentication-order\b"),
                braces_drop_block(("system", "radius-server")),
                braces_drop_block(("system", "tacplus-server")),
            ),
        ),
        for_format(
            append("set system authentication-order [ radius password ]", "set system radius-server 192.0.2.5"),
            braces_insert(("system",), "authentication-order [ radius password ];", "radius-server {", "    192.0.2.5;", "}"),
        ),
    ),
    "CIS-JUNOS-NO-CLEARTEXT-SERVICES": (
        "mgmt-transport",
        for_format(append("set system services telnet"), braces_insert(("system", "services"), "telnet;")),
        None,
    ),
    "CIS-JUNOS-IDLE-TIMEOUT": (
        "idle-timeout",
        for_format(
            append("set system login idle-timeout 0"),
            replace_leaf(("system", "login"), r"idle-timeout\b", "idle-timeout 0;"),
        ),
        for_format(
            append("set system login idle-timeout 5"),
            replace_leaf(("system", "login"), r"idle-timeout\b", "idle-timeout 5;"),
        ),
    ),
    "CIS-JUNOS-MGMT-FILTER": (
        "mgmt-acl",
        for_format(
            drop(r"set interfaces lo0 .*filter\b"),
            braces_drop_all(("interfaces", "lo0"), "filter"),
        ),
        for_format(
            append("set interfaces lo0 unit 0 family inet filter input protect-re"),
            braces_insert(("interfaces", "lo0", "unit 0", "family inet", "filter"), "input protect-re;"),
        ),
    ),
    "CIS-JUNOS-ROOT-AUTH-HASHED": (
        "credentials",
        for_format(
            drop(r"set system root-authentication encrypted-password\b"),
            braces_drop_leaf(("system", "root-authentication"), r"encrypted-password\b"),
        ),
        for_format(
            append('set system root-authentication encrypted-password "$6$abcd$0123456789"'),
            braces_insert(("system", "root-authentication"), 'encrypted-password "$6$abcd$0123456789";'),
        ),
    ),
    "CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY": (
        "snmp-default",
        for_format(
            append("set snmp community public authorization read-only"),
            braces_insert(("snmp",), "community public {", "    authorization read-only;", "}"),
        ),
        None,
    ),
    "CIS-JUNOS-SNMP-NO-WRITE": (
        "snmp-write",
        for_format(
            append("set snmp community s3cr3t authorization read-write"),
            braces_insert(("snmp",), "community s3cr3t {", "    authorization read-write;", "}"),
        ),
        None,
    ),
    "CIS-JUNOS-LOGIN-BANNER": (
        "banner",
        for_format(
            drop(r"set system login (message|announcement)\b"),
            braces_drop_leaf(("system", "login"), r"(message|announcement)\b"),
        ),
        for_format(
            append('set system login message "Authorized use only"'),
            braces_insert(("system", "login"), 'message "Authorized use only";'),
        ),
    ),
    "CIS-JUNOS-PASSWORD-MIN-LENGTH": (
        "password-policy",
        for_format(
            drop(r"set system login password minimum-length\b"),
            braces_drop_leaf(("system", "login", "password"), r"minimum-length\b"),
        ),
        for_format(
            append("set system login password minimum-length 12"),
            replace_leaf(("system", "login", "password"), r"minimum-length\b", "minimum-length 12;"),
        ),
    ),
    "CIS-JUNOS-NO-JWEB-HTTP": (
        "mgmt-http",
        for_format(
            append("set system services web-management http"),
            braces_insert(("system", "services", "web-management"), "http;"),
        ),
        for_format(None, braces_drop_leaf(("system", "services", "web-management"), r"http\b")),
    ),
    "CIS-JUNOS-SSH-V2": (
        "ssh-version",
        for_format(
            append("set system services ssh protocol-version v1"),
            replace_leaf(("system", "services", "ssh"), r"protocol-version\b", "protocol-version v1;"),
        ),
        for_format(
            append("set system services ssh", "set system services ssh protocol-version v2"),
            replace_leaf(("system", "services", "ssh"), r"protocol-version\b", "protocol-version v2;"),
        ),
    ),
    "CIS-JUNOS-SYSLOG-DESTINATION": (
        "logging",
        for_format(drop(r"set system syslog\b"), braces_drop_block(("system", "syslog"))),
        for_format(
            append("set system syslog host 192.0.2.10 any", "set system syslog file messages any"),
            braces_insert(("system", "syslog"), "host 192.0.2.10 {", "    any any;", "}", "file messages {", "    any any;", "}"),
        ),
    ),
    "CIS-JUNOS-NTP-CONFIGURED": (
        "ntp",
        for_format(drop(r"set system ntp server\b"), braces_drop_block(("system", "ntp"))),
        for_format(
            append("set system ntp server 192.0.2.20"),
            braces_insert(("system", "ntp"), "server 192.0.2.20;"),
        ),
    ),
}


def verdicts(engine, parser_cls, text):
    baseline = parser_cls().parse(text, source_file="mutant")
    return {result.rule_id: result.status.value for result in engine.evaluate(baseline)}


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cli.add_argument("--platform", default="cisco_ios", choices=["cisco_ios", "juniper_junos"])
    args = cli.parse_args()

    mutations = IOS_MUTATIONS if args.platform == "cisco_ios" else JUNOS_MUTATIONS
    corpus = sorted(
        path
        for path in (REPO_ROOT / "dataset" / "real_world" / args.platform).iterdir()
        if path.is_file() and path.suffix != ".json"
    )
    ruleset = load_framework("CIS", args.platform, allow_cross_platform=True)
    engine = ComplianceEngine(ruleset)
    parser_cls, _ = select_parser("", vendor=args.platform)

    out_dir = REFERENCE / "mutants" / args.platform
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)

    manifest, rows = [], []
    per_class = defaultdict(lambda: {"applicable": 0, "detected": 0, "missed": 0, "false_pass": 0, "collateral": 0})

    for config_path in corpus:
        text = config_path.read_text(encoding="utf-8", errors="replace")
        before = verdicts(engine, parser_cls, text)
        for rule_id, (mutation_class, weaken, harden) in mutations.items():
            for direction, edit in ((WEAKEN, weaken), (HARDEN, harden)):
                if edit is None:
                    continue
                # A weakening is only meaningful if the control is not already
                # failing; a hardening only if it is not already passing.
                if direction == WEAKEN and before[rule_id] == "FAIL":
                    continue
                if direction == HARDEN and before[rule_id] == "PASS":
                    continue
                mutated_text = edit(text)
                if mutated_text == text:
                    continue  # the edit did not apply to this configuration
                after = verdicts(engine, parser_cls, mutated_text)
                expected = "FAIL" if direction == WEAKEN else "PASS"
                detected = after[rule_id] == expected
                false_pass = direction == WEAKEN and after[rule_id] == "PASS"
                collateral = sum(1 for r in before if r != rule_id and before[r] != after[r])

                name = f"{config_path.stem}__{mutation_class}__{direction}.cfg"
                (out_dir / name).write_text(mutated_text, encoding="utf-8", newline="")
                manifest.append(
                    {
                        "file": name,
                        "config": config_path.name,
                        "rule": rule_id,
                        "class": mutation_class,
                        "direction": direction,
                        "before": before[rule_id],
                        "after": after[rule_id],
                        "expected": expected,
                        "detected": detected,
                        "false_pass": false_pass,
                        "collateral": collateral,
                    }
                )
                stats = per_class[mutation_class]
                stats["applicable"] += 1
                stats["detected"] += int(detected)
                stats["missed"] += int(not detected)
                stats["false_pass"] += int(false_pass)
                stats["collateral"] += collateral
                rows.append((mutation_class, direction, before[rule_id], after[rule_id], detected))

    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")

    RESULTS.mkdir(exist_ok=True)
    tsv = RESULTS / f"rq5_mutation_{args.platform}.tsv"
    with tsv.open("w", encoding="utf-8") as sink:
        sink.write("class\tapplicable\tdetected\tmissed\tfalse_pass\tmean_collateral\n")
        for mutation_class in sorted(per_class):
            s = per_class[mutation_class]
            sink.write(
                f"{mutation_class}\t{s['applicable']}\t{s['detected']}\t{s['missed']}\t{s['false_pass']}\t"
                f"{s['collateral'] / max(s['applicable'], 1):.2f}\n"
            )
        total = {k: sum(s[k] for s in per_class.values()) for k in ("applicable", "detected", "missed", "false_pass", "collateral")}
        sink.write(
            f"TOTAL\t{total['applicable']}\t{total['detected']}\t{total['missed']}\t{total['false_pass']}\t"
            f"{total['collateral'] / max(total['applicable'], 1):.2f}\n"
        )
    print(tsv.read_text(encoding="utf-8"))
    print(f"{len(manifest)} mutants written to {out_dir}")


if __name__ == "__main__":
    main()
