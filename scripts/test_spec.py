"""
BRUTAL UNSEEN-CONFIG FRONTEND E2E VALIDATION RUNNER
Automates browser testing against the real ConfigIQ frontend using Playwright.
Exercises the full end-to-end stack:
UI Dropzone/Picker -> POST /api/upload -> Parsing/Extraction/Engine -> UI Render
"""
import asyncio
import json
import os
import sys
import time
import socket
from pathlib import Path
from typing import Dict, Any, List

import uvicorn
from playwright.sync_api import sync_playwright

from auditor.web.app import create_app

PORT = 8899
BASE_URL = f"http://127.0.0.1:{PORT}"
CORPUS_DIR = Path("d:/sih/unseen_test_corpus")

# Independent Expected Security Baseline / State definitions
EXPECTATIONS = {
    "unseen_cisco_ios.conf": {
        "platform": "cisco_ios",
        "expected_status": "audited",
        "hostname": "EDGE-RTR-01",
        "checks": {
            "telnet_disabled": True,
            "ssh_enabled": True,
            "password_encryption": True,
            "enable_secret": True,
            "banner_motd": True,
            "logging_host": True
        }
    },
    "unseen_juniper_junos.conf": {
        "platform": "juniper_junos",
        "expected_status": "audited",
        "hostname": "CR-MX480-NYC",
        "checks": {
            "telnet_disabled": True,
            "ssh_enabled": True,
            "root_secret": True,
            "syslog_host": True
        }
    },
    "unseen_fortios.conf": {
        "platform": "fortinet_fortios",
        "expected_status": "audited",
        "hostname": "FGT100F-HQ-FW",
        "checks": {
            "telnet_disabled": True,
            "ssh_enabled": True,
            "https_enabled": True,
            "trusthost_restricted": True
        }
    },
    "unseen_arista_eos.conf": {
        "platform": "arista_eos",
        "expected_status": "audited",
        "hostname": "leaf1-spine-fabric",
        "checks": {
            "telnet_disabled": True,
            "ssh_enabled": True,
            "https_enabled": True
        }
    },
    "unseen_paloalto_panos.xml": {
        "platform": "paloalto_panos",
        "expected_status": "audited",
        "hostname": "PA-5220-DC1",
        "checks": {
            "telnet_disabled": True,
            "http_disabled": True
        }
    },
    "unseen_mikrotik_ros.rsc": {
        "platform": "mikrotik_routeros",
        "expected_status": "audited",
        "hostname": "MikroTik-CCR2004",
        "checks": {
            "telnet_disabled": True,
            "ssh_enabled": True,
            "http_disabled": True,
            "https_enabled": True
        }
    },
    "unseen_aws_sg.json": {
        "platform": "aws_security_group",
        "expected_status": "audited",
        "hostname": "prod-dmz-web-sg",
        "checks": {
            "open_ssh": False
        }
    },
    "unseen_checkpoint_gaia.conf": {
        "platform": "checkpoint_gaia",
        "expected_status": "audited",
        "hostname": "CP-Gateway-Cluster01",
        "checks": {
            "inactivity_timeout": True,
            "banner_set": True,
            "ntp_active": True
        }
    },
    "unseen_cisco_variation.conf": {
        "platform": "cisco_ios",
        "expected_status": "audited",
        "hostname": "EDGE-RTR-01",
        "equivalent_to": "unseen_cisco_ios.conf"
    },
    "unseen_junos_variation.conf": {
        "platform": "juniper_junos",
        "expected_status": "audited",
        "hostname": "CR-MX480-NYC",
        "equivalent_to": "unseen_juniper_junos.conf"
    },
    "unseen_fortios_variation.conf": {
        "platform": "fortinet_fortios",
        "expected_status": "audited",
        "hostname": "FGT100F-HQ-FW",
        "equivalent_to": "unseen_fortios.conf"
    },
    "unseen_neg_a_random.txt": {
        "negative": True,
        "allowed_statuses": ["unknown_vendor", "parse_error", "audited"],
        "must_not_pass_all": True
    },
    "unseen_neg_b_empty.conf": {
        "negative": True,
        "allowed_statuses": ["parse_error", "unknown_vendor"],
        "must_not_pass_all": True
    },
    "unseen_neg_c_truncated.conf": {
        "negative": True,
        "platform": "cisco_ios",
        "allowed_statuses": ["audited", "parse_error", "unknown_vendor"],
        "must_not_pass_all": True
    },
    "unseen_neg_d_malformed.xml": {
        "negative": True,
        "allowed_statuses": ["parse_error", "unknown_vendor"],
        "must_not_pass_all": True
    },
    "unseen_neg_e_unknown_cmd.conf": {
        "negative": True,
        "platform": "cisco_ios",
        "must_not_crash": True
    },
    "unseen_neg_f_missing_hdr.conf": {
        "negative": True,
        "allowed_statuses": ["unknown_vendor", "parse_error", "audited"],
        "must_not_pass_all": True
    },
    "unseen_sophos_xgs.xml": {
        "platform": "sophos_sfos",
        "expected_status": "audited",
        "must_have_reviews": True,
        "must_not_fabricate_pass": True
    },
    "prod_as1border1.cfg": {
        "platform": "cisco_ios",
        "expected_status": "audited",
        "hostname": "as1border1",
        "is_production": True
    }
}

print("Loaded test runner script template.")
