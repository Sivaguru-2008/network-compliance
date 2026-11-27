"""Build the ground-truth compliance evaluation benchmark across all 13 security rules.

Generates:
1. Ground truth manifest (evaluation/compliance_benchmark/ground_truth.json)
2. Benchmark case configuration files in evaluation/compliance_benchmark/cases/
   - Independently labeled COMPLIANT cases
   - Independently labeled VIOLATION cases (single-mutation derived from real base)
   - Independently labeled UNKNOWN/ABSENT cases (legitimately ambiguous or unconfigured)
"""

import json
import os
from pathlib import Path
from typing import Dict, List, Any

BENCHMARK_DIR = Path("evaluation/compliance_benchmark")
CASES_DIR = BENCHMARK_DIR / "cases"
GROUND_TRUTH_FILE = BENCHMARK_DIR / "ground_truth.json"

# Base Compliant Cisco IOS Template (derived from Stanford campus operational configs)
CISCO_COMPLIANT_BASE = """! Compliant Cisco IOS Base Template derived from Stanford Campus Router
version 15.2
service timestamps log datetime msec
service password-encryption
hostname stanford-compliant-core01
!
security passwords min-length 12
enable secret 9 $9$HGKdfjk389274jhsdgf78234
no enable password
!
aaa new-model
aaa authentication login default group tacacs+ local
aaa authorization exec default group tacacs+ local
!
ip domain name stanford.edu
ip ssh version 2
ip ssh time-out 60
ip ssh authentication-retries 3
!
no ip http server
no ip http secure-server
!
logging on
logging buffered 64000 informational
logging host 171.64.2.192
logging trap informational
!
ntp server 171.64.0.87
ntp server 171.64.0.88
!
access-list 99 remark MANAGEMENT-HOSTS
access-list 99 permit 171.64.0.0 0.3.255.255
access-list 99 deny any log
!
snmp-server community StanfordSecNMS RO 99
!
interface GigabitEthernet0/0
 description Core Uplink to Stanford Backbone
 ip address 171.64.2.1 255.255.255.0
 no shutdown
!
interface Loopback0
 ip address 171.64.0.1 255.255.255.255
!
banner login ^C
*****************************************************************
* Authorized Stanford University Network Administrators Only.   *
* All access and commands are monitored and audited.            *
*****************************************************************
^C
!
line con 0
 exec-timeout 10 0
 transport output none
line vty 0 4
 access-class 99 in
 exec-timeout 10 0
 transport input ssh
line vty 5 15
 access-class 99 in
 exec-timeout 10 0
 transport input ssh
!
end
"""

# Base Compliant Juniper Junos Template (derived from Internet2 PoP operational configs)
JUNOS_COMPLIANT_BASE = """/* Compliant Juniper Junos Base Template derived from Internet2 PoP Core Routers */
system {
    host-name internet2-compliant-mx960;
    authentication-order [ tacplus password ];
    root-authentication {
        encrypted-password "$6$b71HjK8.$p89Hjkl98234jkhsdgf7234.";
    }
    tacplus-server {
        10.20.30.45 {
            secret "$9$q87234kjhsd";
            source-address 10.20.0.1;
        }
    }
    login {
        message "Authorized Internet2 Network Operations Only. All sessions logged.";
        password {
            format sha512;
            minimum-length 12;
        }
        class secure-ops {
            idle-timeout 10;
            permissions all;
        }
        user netops {
            class secure-ops;
        }
    }
    services {
        ssh {
            protocol-version v2;
        }
    }
    syslog {
        host 10.20.30.40 {
            any notice;
            authorization info;
        }
        file messages {
            any notice;
        }
    }
    ntp {
        server 10.20.30.41;
        server 10.20.30.42;
    }
}
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re;
                }
                address 10.10.10.1/32;
            }
        }
    }
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.20.0.1/24;
            }
        }
    }
}
firewall {
    family inet {
        filter protect-re {
            term allow-mgmt {
                from {
                    source-address {
                        10.20.30.0/24;
                    }
                    protocol tcp;
                    destination-port ssh;
                }
                then accept;
            }
            term default-deny {
                then {
                    log;
                    discard;
                }
            }
        }
    }
}
snmp {
    community Internet2SecNMS {
        authorization read-only;
        clients {
            10.20.30.0/24;
            0.0.0.0/0 restrict;
        }
    }
}
"""

RULES = [
    "aaa_enabled",
    "secure_vty_transport",
    "vty_idle_timeout",
    "enable_secret_encrypted",
    "no_default_snmp_community",
    "http_server_disabled",
    "ssh_version_2",
    "logging_enabled",
    "management_acl",
    "login_banner",
    "password_min_length",
    "ntp_configured",
    "no_write_snmp_community",
]


def build_benchmark_cases() -> List[Dict[str, Any]]:
    cases = []

    # 1. Base Compliant Cases for both Cisco and Junos
    cisco_comp_file = CASES_DIR / "cisco_all_rules_compliant.cfg"
    cisco_comp_file.write_text(CISCO_COMPLIANT_BASE, encoding="utf-8")
    for r in RULES:
        cases.append({
            "case_id": f"cisco_base_compliant_{r}",
            "target_rule": r,
            "vendor": "cisco",
            "platform": "cisco_ios",
            "filename": "cisco_all_rules_compliant.cfg",
            "local_path": str(cisco_comp_file.as_posix()),
            "case_type": "COMPLIANT",
            "mutation_applied": "none (hardened compliant base)",
            "expected_status": "PASS",
            "remediation_testable": False,
        })

    junos_comp_file = CASES_DIR / "junos_all_rules_compliant.conf"
    junos_comp_file.write_text(JUNOS_COMPLIANT_BASE, encoding="utf-8")
    for r in RULES:
        cases.append({
            "case_id": f"junos_base_compliant_{r}",
            "target_rule": r,
            "vendor": "juniper",
            "platform": "juniper_junos",
            "filename": "junos_all_rules_compliant.conf",
            "local_path": str(junos_comp_file.as_posix()),
            "case_type": "COMPLIANT",
            "mutation_applied": "none (hardened compliant base)",
            "expected_status": "PASS",
            "remediation_testable": False,
        })

    # 2. Rule-Specific Controlled Mutations (VIOLATIONS) & UNKNOWN/ABSENT Cases

    # --- Rule 1: aaa_enabled ---
    cisco_aaa_viol = CISCO_COMPLIANT_BASE.replace(
        "aaa new-model\naaa authentication login default group tacacs+ local\naaa authorization exec default group tacacs+ local",
        "no aaa new-model"
    )
    f = CASES_DIR / "cisco_viol_aaa_enabled.cfg"
    f.write_text(cisco_aaa_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_aaa_enabled",
        "target_rule": "aaa_enabled",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Replaced 'aaa new-model' with 'no aaa new-model'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_aaa_viol = JUNOS_COMPLIANT_BASE.replace(
        "authentication-order [ tacplus password ];\n",
        ""
    ).replace(
        """    tacplus-server {
        10.20.30.45 {
            secret "$9$q87234kjhsd";
            source-address 10.20.0.1;
        }
    }
""",
        ""
    )
    f = CASES_DIR / "junos_viol_aaa_enabled.conf"
    f.write_text(junos_aaa_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_aaa_enabled",
        "target_rule": "aaa_enabled",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed authentication-order and tacplus-server blocks",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 2: secure_vty_transport ---
    cisco_vty_trans_viol = CISCO_COMPLIANT_BASE.replace(
        "transport input ssh",
        "transport input telnet ssh"
    )
    f = CASES_DIR / "cisco_viol_secure_vty_transport.cfg"
    f.write_text(cisco_vty_trans_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_secure_vty_transport",
        "target_rule": "secure_vty_transport",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Changed 'transport input ssh' to 'transport input telnet ssh'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "cisco_unknown_secure_vty_transport",
        "target_rule": "secure_vty_transport",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": "bbra_rtr.cfg",
        "local_path": "dataset/real_world/cisco_ios/bbra_rtr.cfg",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Stanford config lacking line vty management definitions",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    junos_vty_trans_viol = JUNOS_COMPLIANT_BASE.replace(
        "    services {\n        ssh {\n            protocol-version v2;\n        }\n    }",
        "    services {\n        ssh {\n            protocol-version v2;\n        }\n        telnet;\n    }"
    )
    f = CASES_DIR / "junos_viol_secure_vty_transport.conf"
    f.write_text(junos_vty_trans_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_secure_vty_transport",
        "target_rule": "secure_vty_transport",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Added 'telnet;' service under system services",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 3: vty_idle_timeout ---
    cisco_vty_to_viol = CISCO_COMPLIANT_BASE.replace(
        "exec-timeout 10 0",
        "exec-timeout 15 0"
    )
    f = CASES_DIR / "cisco_viol_vty_idle_timeout.cfg"
    f.write_text(cisco_vty_to_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_vty_idle_timeout",
        "target_rule": "vty_idle_timeout",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Changed exec-timeout to 15 minutes (900 seconds > 600 limit)",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "cisco_unknown_vty_idle_timeout",
        "target_rule": "vty_idle_timeout",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": "bbra_rtr.cfg",
        "local_path": "dataset/real_world/cisco_ios/bbra_rtr.cfg",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Stanford config lacking line vty exec-timeout",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    junos_vty_to_viol = JUNOS_COMPLIANT_BASE.replace(
        "idle-timeout 10;",
        "idle-timeout 20;"
    )
    f = CASES_DIR / "junos_viol_vty_idle_timeout.conf"
    f.write_text(junos_vty_to_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_vty_idle_timeout",
        "target_rule": "vty_idle_timeout",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Set login class idle-timeout to 20 minutes (1200 seconds > 600)",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "junos_absent_vty_idle_timeout",
        "target_rule": "vty_idle_timeout",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": "atla.conf",
        "local_path": "dataset/real_world/juniper_junos/atla.conf",
        "case_type": "VIOLATION",
        "mutation_applied": "Real Internet2 config lacking system login idle-timeout (evaluates to 0 seconds)",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 4: enable_secret_encrypted ---
    cisco_sec_viol = CISCO_COMPLIANT_BASE.replace(
        "enable secret 9 $9$HGKdfjk389274jhsdgf78234\nno enable password\n",
        "enable password 0 InsecurePlainPassword123\n"
    ).replace(
        "service password-encryption\n",
        "no service password-encryption\n"
    )
    f = CASES_DIR / "cisco_viol_enable_secret_encrypted.cfg"
    f.write_text(cisco_sec_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_enable_secret_encrypted",
        "target_rule": "enable_secret_encrypted",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Replaced hashed enable secret with plaintext enable password and disabled password-encryption",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_sec_viol = JUNOS_COMPLIANT_BASE.replace(
        'encrypted-password "$6$b71HjK8.$p89Hjkl98234jkhsdgf7234.";',
        'plain-text-password "InsecurePassword123";'
    )
    f = CASES_DIR / "junos_viol_enable_secret_encrypted.conf"
    f.write_text(junos_sec_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_enable_secret_encrypted",
        "target_rule": "enable_secret_encrypted",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Configured plain-text-password under root-authentication",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 5: no_default_snmp_community ---
    cisco_snmp_def_viol = CISCO_COMPLIANT_BASE.replace(
        "snmp-server community StanfordSecNMS RO 99",
        "snmp-server community public RO 99"
    )
    f = CASES_DIR / "cisco_viol_no_default_snmp_community.cfg"
    f.write_text(cisco_snmp_def_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_no_default_snmp_community",
        "target_rule": "no_default_snmp_community",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Added default community 'public'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_snmp_def_viol = JUNOS_COMPLIANT_BASE.replace(
        "community Internet2SecNMS",
        "community public"
    )
    f = CASES_DIR / "junos_viol_no_default_snmp_community.conf"
    f.write_text(junos_snmp_def_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_no_default_snmp_community",
        "target_rule": "no_default_snmp_community",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Defined SNMP community 'public'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 6: http_server_disabled ---
    cisco_http_viol = CISCO_COMPLIANT_BASE.replace(
        "no ip http server\nno ip http secure-server",
        "ip http server\nno ip http secure-server"
    )
    f = CASES_DIR / "cisco_viol_http_server_disabled.cfg"
    f.write_text(cisco_http_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_http_server_disabled",
        "target_rule": "http_server_disabled",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Explicitly enabled 'ip http server'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "cisco_unknown_http_server_disabled",
        "target_rule": "http_server_disabled",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": "bbra_rtr.cfg",
        "local_path": "dataset/real_world/cisco_ios/bbra_rtr.cfg",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Stanford config lacking ip http server statement",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    junos_http_viol = JUNOS_COMPLIANT_BASE.replace(
        "    services {\n        ssh {\n            protocol-version v2;\n        }\n    }",
        "    services {\n        ssh {\n            protocol-version v2;\n        }\n        web-management {\n            http;\n        }\n    }"
    )
    f = CASES_DIR / "junos_viol_http_server_disabled.conf"
    f.write_text(junos_http_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_http_server_disabled",
        "target_rule": "http_server_disabled",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Enabled web-management http service under system services",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 7: ssh_version_2 ---
    cisco_ssh_viol = CISCO_COMPLIANT_BASE.replace(
        "ip ssh version 2",
        "ip ssh version 1"
    )
    f = CASES_DIR / "cisco_viol_ssh_version_2.cfg"
    f.write_text(cisco_ssh_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_ssh_version_2",
        "target_rule": "ssh_version_2",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Configured 'ip ssh version 1'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "cisco_unknown_ssh_version_2",
        "target_rule": "ssh_version_2",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": "bbra_rtr.cfg",
        "local_path": "dataset/real_world/cisco_ios/bbra_rtr.cfg",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Stanford config lacking ip ssh version statement",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    junos_ssh_viol = JUNOS_COMPLIANT_BASE.replace(
        "protocol-version v2;",
        "protocol-version v1;"
    )
    f = CASES_DIR / "junos_viol_ssh_version_2.conf"
    f.write_text(junos_ssh_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_ssh_version_2",
        "target_rule": "ssh_version_2",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Set SSH protocol-version v1",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "junos_unknown_ssh_version_2",
        "target_rule": "ssh_version_2",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": "chic.conf",
        "local_path": "dataset/real_world/juniper_junos/chic.conf",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Internet2 config with SSH enabled but no protocol-version specified",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    # --- Rule 8: logging_enabled ---
    cisco_log_viol = CISCO_COMPLIANT_BASE.replace(
        "logging on\nlogging buffered 64000 informational\nlogging host 171.64.2.192\nlogging trap informational\n",
        "no logging on\n"
    )
    f = CASES_DIR / "cisco_viol_logging_enabled.cfg"
    f.write_text(cisco_log_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_logging_enabled",
        "target_rule": "logging_enabled",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Replaced logging configuration with 'no logging on'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_log_viol = JUNOS_COMPLIANT_BASE.replace(
        """    syslog {
        host 10.20.30.40 {
            any notice;
            authorization info;
        }
        file messages {
            any notice;
        }
    }
""",
        ""
    )
    f = CASES_DIR / "junos_viol_logging_enabled.conf"
    f.write_text(junos_log_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_logging_enabled",
        "target_rule": "logging_enabled",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed all syslog host and file definitions",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 9: management_acl ---
    cisco_mgmt_acl_viol = CISCO_COMPLIANT_BASE.replace(
        "access-class 99 in\n",
        ""
    )
    f = CASES_DIR / "cisco_viol_management_acl.cfg"
    f.write_text(cisco_mgmt_acl_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_management_acl",
        "target_rule": "management_acl",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed 'access-class 99 in' from VTY line definitions",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "cisco_unknown_management_acl",
        "target_rule": "management_acl",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": "bbra_rtr.cfg",
        "local_path": "dataset/real_world/cisco_ios/bbra_rtr.cfg",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Stanford config lacking line vty blocks",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    junos_mgmt_acl_viol = JUNOS_COMPLIANT_BASE.replace(
        """                filter {
                    input protect-re;
                }
""",
        ""
    )
    f = CASES_DIR / "junos_viol_management_acl.conf"
    f.write_text(junos_mgmt_acl_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_management_acl",
        "target_rule": "management_acl",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed input firewall filter from lo0.0 interface",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 10: login_banner ---
    cisco_banner_viol = CISCO_COMPLIANT_BASE.replace(
        """banner login ^C
*****************************************************************
* Authorized Stanford University Network Administrators Only.   *
* All access and commands are monitored and audited.            *
*****************************************************************
^C
""",
        "no banner login\nno banner motd\n"
    )
    f = CASES_DIR / "cisco_viol_login_banner.cfg"
    f.write_text(cisco_banner_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_login_banner",
        "target_rule": "login_banner",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed login banner and motd definitions",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_banner_viol = JUNOS_COMPLIANT_BASE.replace(
        'message "Authorized Internet2 Network Operations Only. All sessions logged.";\n',
        ""
    )
    f = CASES_DIR / "junos_viol_login_banner.conf"
    f.write_text(junos_banner_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_login_banner",
        "target_rule": "login_banner",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed login message from system login configuration",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 11: password_min_length ---
    cisco_pw_len_viol = CISCO_COMPLIANT_BASE.replace(
        "security passwords min-length 12",
        "security passwords min-length 4"
    )
    f = CASES_DIR / "cisco_viol_password_min_length.cfg"
    f.write_text(cisco_pw_len_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_password_min_length",
        "target_rule": "password_min_length",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Reduced security passwords min-length to 4 (< 8)",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_pw_len_viol = JUNOS_COMPLIANT_BASE.replace(
        "minimum-length 12;",
        "minimum-length 6;"
    )
    f = CASES_DIR / "junos_viol_password_min_length.conf"
    f.write_text(junos_pw_len_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_password_min_length",
        "target_rule": "password_min_length",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Set system login password minimum-length to 6 (< 8)",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    cases.append({
        "case_id": "junos_unknown_password_min_length",
        "target_rule": "password_min_length",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": "atla.conf",
        "local_path": "dataset/real_world/juniper_junos/atla.conf",
        "case_type": "UNKNOWN_ABSENT",
        "mutation_applied": "Real Internet2 config lacking explicit password minimum-length",
        "expected_status": "NEEDS_REVIEW",
        "remediation_testable": False,
    })

    # --- Rule 12: ntp_configured ---
    cisco_ntp_viol = CISCO_COMPLIANT_BASE.replace(
        "ntp server 171.64.0.87\nntp server 171.64.0.88\n",
        ""
    )
    f = CASES_DIR / "cisco_viol_ntp_configured.cfg"
    f.write_text(cisco_ntp_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_ntp_configured",
        "target_rule": "ntp_configured",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed all ntp server configuration statements",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_ntp_viol = JUNOS_COMPLIANT_BASE.replace(
        """    ntp {
        server 10.20.30.41;
        server 10.20.30.42;
    }
""",
        ""
    )
    f = CASES_DIR / "junos_viol_ntp_configured.conf"
    f.write_text(junos_ntp_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_ntp_configured",
        "target_rule": "ntp_configured",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Removed all ntp server configuration blocks",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    # --- Rule 13: no_write_snmp_community ---
    cisco_snmp_rw_viol = CISCO_COMPLIANT_BASE.replace(
        "snmp-server community StanfordSecNMS RO 99",
        "snmp-server community InsecureWriteCommunity RW 99"
    )
    f = CASES_DIR / "cisco_viol_no_write_snmp_community.cfg"
    f.write_text(cisco_snmp_rw_viol, encoding="utf-8")
    cases.append({
        "case_id": "cisco_viol_no_write_snmp_community",
        "target_rule": "no_write_snmp_community",
        "vendor": "cisco",
        "platform": "cisco_ios",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Configured read-write SNMP community with RW privilege",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    junos_snmp_rw_viol = JUNOS_COMPLIANT_BASE.replace(
        "authorization read-only;",
        "authorization read-write;"
    )
    f = CASES_DIR / "junos_viol_no_write_snmp_community.conf"
    f.write_text(junos_snmp_rw_viol, encoding="utf-8")
    cases.append({
        "case_id": "junos_viol_no_write_snmp_community",
        "target_rule": "no_write_snmp_community",
        "vendor": "juniper",
        "platform": "juniper_junos",
        "filename": f.name,
        "local_path": str(f.as_posix()),
        "case_type": "VIOLATION",
        "mutation_applied": "Configured SNMP community with 'authorization read-write'",
        "expected_status": "FAIL",
        "remediation_testable": True,
    })

    return cases


def main():
    os.makedirs(CASES_DIR, exist_ok=True)
    cases = build_benchmark_cases()
    manifest_data = {
        "version": "1.0.0",
        "description": "Controlled ground-truth compliance evaluation benchmark across all 13 security rules.",
        "total_cases": len(cases),
        "rules_covered": RULES,
        "cases": cases,
    }
    with open(GROUND_TRUTH_FILE, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)
    print(f"Generated {len(cases)} benchmark cases across {len(RULES)} rules.")
    print(f"Ground truth saved to: {GROUND_TRUTH_FILE}")


if __name__ == "__main__":
    main()
