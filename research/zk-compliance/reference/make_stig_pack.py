"""A second rule pack, in the style of a DISA STIG profile for IOS.

The point is not to reproduce a benchmark we cannot redistribute, and no STIG
clause numbers are asserted. The point is that the approach is not tuned to the
CIS pack: this profile is stricter in the places a DoD hardening profile is
stricter (fifteen-character passwords, SSH v2 as its own requirement, a
management ACL at high severity, a mandatory remote syslog destination rather
than "remote *or* buffered"), and it reads only fields the deployed guest
already models, so the *same published program* proves it -- only H(R) changes.

Writes reference/rulepack_stig_cisco_ios.json (canonical JSON, the bytes whose
SHA-256 is H(R)) and checks every rule against the auditor's own rule model.

    python research/zk-compliance/reference/make_stig_pack.py
"""

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT))

from auditor.models.rule import ComplianceRule  # noqa: E402

PLATFORM = "cisco_ios"

#: (id, severity, condition, title) -- conditions read only fields already in
#: the guest's baseline vocabulary, so no new guest is needed (see RQ7).
RULES = [
    ("STIG-IOS-AAA-CENTRAL", "high",
     {"field": "aaa_enabled", "operator": "is_true"},
     "Authentication is centralised"),
    ("STIG-IOS-NO-CLEARTEXT-MGMT", "high",
     {"all_of": [{"field": "telnet_enabled", "operator": "is_false"},
                 {"field": "vty_transport_input", "operator": "subset_of", "value": ["ssh"]}]},
     "Management transport is SSH only"),
    ("STIG-IOS-SSH-V2", "high",
     {"field": "ssh_version", "operator": "equals", "value": 2},
     "SSH protocol version 2 is enforced"),
    ("STIG-IOS-SESSION-TIMEOUT", "medium",
     {"all_of": [{"field": "vty_exec_timeout_seconds", "operator": "greater_than", "value": 0},
                 {"field": "vty_exec_timeout_seconds", "operator": "less_or_equal", "value": 600}]},
     "Idle management sessions are terminated within ten minutes"),
    ("STIG-IOS-MGMT-ACL", "high",
     {"field": "management_acl_applied", "operator": "is_true"},
     "Management access is restricted by an access class"),
    ("STIG-IOS-LOGIN-BANNER", "medium",
     {"field": "login_banner_present", "operator": "is_true"},
     "A login notice is presented before authentication"),
    ("STIG-IOS-PASSWORD-LENGTH", "medium",
     {"field": "password_min_length", "operator": "greater_or_equal", "value": 15},
     "Passwords are at least fifteen characters"),
    ("STIG-IOS-PASSWORD-ENCRYPTION", "high",
     {"field": "password_encryption", "operator": "is_true"},
     "Stored passwords are not readable"),
    ("STIG-IOS-ENABLE-SECRET", "high",
     {"field": "enable_secret_set", "operator": "is_true"},
     "The privileged-mode credential is hashed"),
    ("STIG-IOS-REMOTE-SYSLOG", "medium",
     {"all_of": [{"field": "logging_enabled", "operator": "is_true"},
                 {"field": "logging_hosts", "operator": "is_not_empty"}]},
     "Logs are sent to a remote collector"),
    ("STIG-IOS-NTP", "medium",
     {"field": "ntp_servers", "operator": "is_not_empty"},
     "Time is synchronised from an authoritative source"),
    ("STIG-IOS-SNMP-NO-DEFAULT", "high",
     {"field": "snmp_communities", "operator": "contains_none", "select": "name",
      "ignore_case": True, "value": ["public", "private"]},
     "No default SNMP community strings"),
    ("STIG-IOS-SNMP-NO-WRITE", "high",
     {"field": "snmp_communities", "operator": "contains_none", "select": "access",
      "ignore_case": True, "value": ["rw"]},
     "No read-write SNMP community strings"),
    ("STIG-IOS-NO-HTTP", "medium",
     {"field": "http_server_enabled", "operator": "is_false"},
     "The HTTP management server is disabled"),
]


def canonical(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def referenced(condition) -> list:
    if "field" in condition:
        return [condition["field"]]
    children = condition.get("all_of") or condition.get("any_of") or []
    return sorted({field for child in children for field in referenced(child)})


def main() -> None:
    rules = []
    for rule_id, severity, condition, title in RULES:
        # Validate through the auditor's own model before shipping the pack:
        # a rule the engine would reject must never reach the guest.
        ComplianceRule(
            id=rule_id,
            title=title,
            description=title + ".",
            severity=severity,
            condition=condition,
            baseline_fields=referenced(condition),
            remediation={"summary": "See the platform hardening guidance for this control."},
        )
        rules.append({"id": rule_id, "severity": severity, "condition": condition})

    pack = {
        "framework": "STIG",
        "framework_version": "DISA STIG control intent for IOS management planes "
                             "(clause numbers not asserted; authored for this artifact)",
        "platform": PLATFORM,
        "rules": rules,
    }
    out = HERE / "rulepack_stig_cisco_ios.json"
    out.write_bytes(canonical(pack))
    import hashlib
    print(f"{len(rules)} rules -> {out.name}")
    print(f"canonical-JSON sha256 {hashlib.sha256(canonical(pack)).hexdigest()}")
    print("fields read:", ", ".join(sorted({f for r in rules for f in referenced(r["condition"])})))


if __name__ == "__main__":
    main()
