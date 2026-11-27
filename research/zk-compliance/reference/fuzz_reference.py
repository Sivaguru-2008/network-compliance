"""Adversarial fidelity corpus for the Rust guest (RQ2, robustness half).

Agreement on real configs says the port is right where configs are ordinary.
This generates configs that are *not* ordinary, aimed at every place a
Python -> Rust port can silently diverge:

* line splitting (CRLF, bare CR, \\x0b, \\x1c, \\u2028 all end a line in Python),
* whitespace classes (tabs, NBSP, ideographic space, \\x1f, \\x0c),
* case folding (upper-case keywords, U+017F, U+0130, U+0131),
* block structure (blank lines and comments inside blocks, tab indents, banners
  whose body looks like config, unterminated macros),
* token edge cases in every normalizer (trailing junk, missing operands, VRFs).

Each case is written to ``fuzz/cases/`` and audited by the Python reference via
export_reference.py, producing ``reference_fuzz.jsonl`` for the difftest.

Run from the repository root:  python research/zk-compliance/reference/fuzz_reference.py [--n 2000]
"""

import argparse
import random
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
CASES = HERE / "fuzz" / "cases"

# Lines and blocks injected at top level. Some are expected to make the
# reference raise; the difftest checks the Rust side errors on exactly those.
IOS_INJECTIONS = [
    "logging event link-status",
    "interface GigabitEthernet9/9\n logging event link-status\n shutdown",
    "logging snmp-authfail",
    "logging alarm informational",
    "logging host 192.0.2.10 vrf MGMT",
    "logging 192.0.2.11",
    "logging buffered 64000",
    "no logging on",
    "logging host",
    "no\tip http server",
    "no  ip http server",
    "ip http server  ",
    "NO IP HTTP SERVER",
    "ip http server extra",
    "ip ssh version 2",
    "ip ssh version  1",
    "ip ssh version 2 extra",
    "service password-encryption",
    "no service password-encryption",
    "SERVICE PASSWORD-ENCRYPTION\t",
    "security passwords min-length 12",
    "security passwords min-length 8 x",
    "aaa new-model ",
    "aaa new-model extra",
    "enable secret 5 $1$abcd$xyz",
    "enable secretx 5 foo",
    "snmp-server community public view V RO 10",
    "snmp-server community Priv RW ipv6 ACL6",
    "snmp-server community",
    "snmp-server community PUBLIC",
    "snmp-server enable traps",
    "ntp server vrf MGMT 198.51.100.1 prefer",
    "ntp server vrf",
    "ntp server 198.51.100.2 key 1",
    "ntp server {a}",
    "logging {x}",
    "banner motd ^C",
    "banner login #Authorized access only#",
    "banner exec",
    "bannerx motd foo",
    "banner motd ^C\nline vty 5 15\n transport input telnet\n^C",
    "line vty 0 4\n transport input all\n exec-timeout 5 30\n access-class 10 in",
    "line vty 5 15\n\ttransport input none\n  exec-timeout 0\n access-class VTY in-x",
    "line vty 0 15\n transport input telnet ssh\n exec-timeout 10\n access-class 10 inbound",
    "line vty 0 4\n transport input ssh\n\n!\n exec-timeout 5 0 extra\n access-class 10 in",
    "line vty 0 4\n  transport input ssh\n exec-timeout 3 0\n   access-class 10 in",
    "line vtyx 0 4\n transport input telnet",
    "LINE VTY 0 4\n TRANSPORT INPUT SSH\n EXEC-TIMEOUT 9 0\n ACCESS-CLASS 1 IN",
    "ſnmp-server community public RO",
    "İp http server",
    "ıp http server",
    "macro name GOOD\n switchport\n@",
    "macro name BAD\n switchport",
]

#: Junos has its own failure surface: two formats, `deactivate` / `inactive:`,
#: quoted values, path-sensitive meanings, and brace nesting.
JUNOS_INJECTIONS = [
    "set system services telnet",
    "set system services ssh protocol-version v2",
    "set system services ssh protocol-version v1",
    "set system services ssh protocol-version two",
    "set system services netconf ssh",  # `ssh` here must NOT count as the SSH server
    "set system services web-management http",
    "set system services web-management https",
    "deactivate system services telnet",
    "deactivate system services",
    "set system login idle-timeout 0",
    "set system login idle-timeout 15",
    "set system login class ops idle-timeout 5",
    "set system login password minimum-length 12",
    "set system login password minimum-length twelve",
    'set system login message "Authorized use only"',
    'set system login announcement "maintenance window"',
    'set system root-authentication encrypted-password "$6$abc$def"',
    'set system root-authentication plain-text-password "hunter2"',
    "set system authentication-order [ radius password ]",
    "set system radius-server 192.0.2.5",
    "set system tacplus-server 192.0.2.6",
    "set snmp community public authorization read-write",
    "set snmp community private authorization read-only clients 10.0.0.0/8",
    "set snmp community",
    "set snmp v3 usm local-engine user alice",
    "set system syslog host 192.0.2.10 any",
    "set system syslog file messages any",
    "set system ntp server 192.0.2.20",
    "set system ntp server",
    "set interfaces lo0 unit 0 family inet filter input protect-re",
    "set interfaces lo0 unit 0 family inet address 10.0.0.1/32",
    'set system host-name "r1 with spaces"',
    'set system login message "unbalanced quote',  # shlex ValueError path
    "system {\n    services {\n        inactive: telnet;\n        ssh;\n    }\n}",
    "system {\n    login {\n        idle-timeout 0;\n    }\n}",
    "inactive: system {\n    services {\n        ssh;\n    }\n}",
    "interfaces {\n    lo0 {\n        unit 0 {\n            family inet {\n                filter {\n                    input protect-re;\n                }\n            }\n        }\n    }\n}",
    "snmp {\n    community public {\n        authorization read-write;\n    }\n}",
    "this line terminates with neither brace nor semicolon",
    "}",
    "};",
    "/* a comment */",
    "# another comment",
]

WEIRD_SPACES = [" ", "　", "\x1f", "\x0c", "\t", "  "]
WEIRD_BREAKS = ["\x0b", "\x1c", " ", "\x85"]


def mutate(lines: list, rng: random.Random, injections: list) -> str:
    lines = list(lines)
    # Structural noise.
    for _ in range(rng.randint(0, 6)):
        lines.insert(rng.randrange(len(lines) + 1), rng.choice(["", "!", " !", " ! note", "  "]))
    if rng.random() < 0.3:
        for _ in range(max(1, len(lines) // 10)):
            if lines:
                lines.pop(rng.randrange(len(lines)))
    # Injections at top level.
    for _ in range(rng.randint(1, 5)):
        block = rng.choice(injections)
        if block.startswith("macro name BAD") and rng.random() < 0.8:
            continue  # keep hard errors rare so most cases still exercise verdicts
        lines[rng.randrange(len(lines) + 1):0] = block.split("\n")
    # Token-level noise.
    for i, line in enumerate(lines):
        roll = rng.random()
        if roll < 0.05 and line.startswith(" "):
            lines[i] = "\t" + line[1:]
        elif roll < 0.08:
            lines[i] = line.upper()
        elif roll < 0.12:
            lines[i] = line + rng.choice([" ", "\t", " ", "\x0c"])
        elif roll < 0.15 and " " in line.strip():
            head, sep, tail = line.rpartition(" ")
            lines[i] = head + rng.choice(WEIRD_SPACES) + tail
        elif roll < 0.16 and line.strip():
            cut = rng.randrange(len(line) + 1)
            lines[i] = line[:cut] + rng.choice(WEIRD_BREAKS) + line[cut:]
    ending = rng.choice(["\n", "\n", "\r\n", "\r"])
    text = ending.join(lines)
    return text + (ending if rng.random() < 0.7 else "")


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cli.add_argument("--n", type=int, default=2000)
    cli.add_argument("--seed", type=int, default=20260921)
    cli.add_argument("--platform", default="cisco_ios", choices=["cisco_ios", "juniper_junos"])
    args = cli.parse_args()

    injections = IOS_INJECTIONS if args.platform == "cisco_ios" else JUNOS_INJECTIONS
    real_dir = REPO_ROOT / "dataset" / "real_world" / args.platform
    seed_files = sorted(path for path in real_dir.iterdir() if path.suffix != ".json")

    rng = random.Random(args.seed)
    seeds = [path.read_text(encoding="utf-8", errors="replace").splitlines() for path in seed_files]
    seeds.append(["hostname EMPTYISH"] if args.platform == "cisco_ios" else ["set system host-name EMPTYISH"])

    global CASES
    CASES = HERE / "fuzz" / args.platform
    if CASES.exists():
        shutil.rmtree(CASES)
    CASES.mkdir(parents=True)
    for index in range(args.n):
        text = mutate(rng.choice(seeds), rng, injections)
        # newline="" keeps \r and \r\n exactly as generated.
        with (CASES / f"case_{index:05d}.cfg").open("w", encoding="utf-8", newline="") as handle:
            handle.write(text)

    subprocess.run(
        [
            sys.executable,
            str(HERE / "export_reference.py"),
            "--platform", args.platform,
            "--corpus", str(CASES),
            "--real",
            "--out", str(HERE / f"reference_fuzz_{args.platform}.jsonl"),
            "--label", "fuzz",
        ],
        check=True,
    )


if __name__ == "__main__":
    main()
