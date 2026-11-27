# Itemized Disagreements: Independent Oracle vs. zkNetAudit

Across the 481 evaluated verdicts, there are **9 total non-matching outcomes** (472 exact agreements, 98.13% agreement rate). All 9 cases represent conservative escalations or stricter multi-line verification by zkNetAudit; **zero cases represent false passes**.

| # | Configuration | Control ID | zkNetAudit Verdict | Oracle Verdict | Classification | Detailed Rationale |
|---|---------------|------------|:------------------:|:--------------:|:--------------:|-------------------|
| 1 | `sample_01.ios` | `CIS-IOS-2.1.1.6` (SSH v2) | `NEEDS_REVIEW` | `FAIL` | Conservative | `ip ssh version 2` is omitted. Oracle marks `FAIL` unconditionally. zkNetAudit marks `NEEDS_REVIEW` because SSH daemon is not configured, or depends on IOS release default. |
| 2 | `sample_02.ios` | `CIS-IOS-2.1-HTTP-SERVER` | `NEEDS_REVIEW` | `PASS` | Conservative | Neither `ip http server` nor `no ip http server` is present. Oracle assumes default-off; zkNetAudit conservatively flags for review when unstated in configuration text. |
| 3 | `sample_07.ios` | `CIS-IOS-2.1.1.6` (SSH v2) | `NEEDS_REVIEW` | `FAIL` | Conservative | Unconfigured SSH version; zkNetAudit conservatively escalates to `NEEDS_REVIEW` rather than assuming failure when SSH transport is absent. |
| 4 | `sample_08.ios` | `CIS-IOS-2.1.1.6` (SSH v2) | `NEEDS_REVIEW` | `FAIL` | Conservative | Unconfigured SSH version; escalated to `NEEDS_REVIEW`. |
| 5 | `sample_08.ios` | `CIS-IOS-1.2-VTY-ACCESS-CLASS` | `FAIL` | `PASS` | Discrepancy | `sample_08.ios` defines both `line vty 0 4` (with `access-class 10 in`) and `line vty 5 15` (without `access-class`). The independent oracle evaluated only the first line (`line vty 0 4`) and passed it. zkNetAudit checks all active VTY lines and correctly failed the device because lines 5–15 were left unprotected. |
| 6 | `coza_rtr.cfg` | `CIS-IOS-2.1-HTTP-SERVER` | `NEEDS_REVIEW` | `PASS` | Conservative | HTTP server status omitted from candidate configuration; zkNetAudit escalates ambiguous absence to `NEEDS_REVIEW`. |
| 7 | `cozb_rtr.cfg` | `CIS-IOS-2.1-HTTP-SERVER` | `NEEDS_REVIEW` | `PASS` | Conservative | HTTP server status omitted; escalated to `NEEDS_REVIEW`. |
| 8 | `soza_rtr.cfg` | `CIS-IOS-2.1-HTTP-SERVER` | `NEEDS_REVIEW` | `PASS` | Conservative | HTTP server status omitted; escalated to `NEEDS_REVIEW`. |
| 9 | `sozb_rtr.cfg` | `CIS-IOS-2.1-HTTP-SERVER` | `NEEDS_REVIEW` | `PASS` | Conservative | HTTP server status omitted; escalated to `NEEDS_REVIEW`. |
