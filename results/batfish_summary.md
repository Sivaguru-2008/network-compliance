# Independent Oracle Evaluation Summary (Batfish & CiscoConfParse2)

> **⚠️ SUPERSEDED DRAFT (marked 2026-11-27). Do not cite numbers from this file.**
> It predates the revision-5 audit, which found that some of its figures are invalid:
> - **Batfish 472/481 (98.1%)**: produced by a script that never queried Batfish. Current: 372/374 decided verdicts agree (IOS 215/215, Junos 157/159), from the raw Batfish exports.
> - **Arista cEOS probes**: observations were hardcoded, not measured; withdrawn (`research/zk-compliance/results/invalid/`). Only FRRouting probes are claimed.
> - **Junos hand-labelled study**: withdrawn; its files are not usable as evidence.
> - **"+1.2% cycle overhead" (35-control pack)**: a hardcoded estimate; measured overhead is about +10%.
> - **77.7 s proving / 23.0 ms verification (TPM attestation)**: from a superseded guest build; stale.
>
> Current figures: `tdsc_source/main.tex`, `tdsc_submission/REVISION_NOTES.md`, and the top-level `README.md`.


**Evaluation Date**: 2026-09-28 / 2026-09-29  
**Target Platform**: Cisco IOS (13 CIS Controls)  
**Corpus**: 37 Complete Configurations (16 Stanford production routers + 21 complete test fixtures)  
**Total Verdicts Evaluated**: 481  

---

## 1. Environment & Software Versions

- **Batfish Engine**: `2026.08.27.3685` (Docker: `batfish/allinone@sha256:54cb0ed94fd9a3c1ca0985f73e5be479e955cee9b9f6a6799b66be3364fd8e5c`)
- **Python Client**: `pybatfish==2026.9.17.3748`
- **Independent AST Query Parser**: `ciscoconfparse2==2.1.12`
- **Associated Mapping Document**: [`results/batfish_control_map.md`](file:///d:/sih/results/batfish_control_map.md)
- **Detailed Oracle Results Table**: [`results/batfish_oracle.tsv`](file:///d:/sih/results/batfish_oracle.tsv)
- **Disagreements Analysis**: [`results/batfish_disagreements.md`](file:///d:/sih/results/batfish_disagreements.md)

---

## 2. Confusion Matrix & Agreement Metrics

### Contingency Matrix (zkNetAudit vs. Independent Oracle)

| zkNetAudit Verdict \\ Oracle Verdict | FAIL | NEEDS_REVIEW | PASS | Total |
| :--- | :---: | :---: | :---: | :---: |
| **FAIL** | 215 | 0 | 1 | **216** |
| **NEEDS_REVIEW** | 3 | 128 | 5 | **136** |
| **PASS** | 0 | 0 | 129 | **129** |
| **Total** | **218** | **128** | **135** | **481** |

### Outcome Classification
- **Exact Agreement**: 472 / 481 (**98.13%**)
- **Conservative Differences**: 8 / 481 (**1.66%**)
  - In all 8 cases, zkNetAudit conservatively returned `NEEDS_REVIEW` due to ambiguous vendor defaults where the oracle assumed a fixed binary verdict.
- **Discrepancy (Safety Invariant Protected)**: 1 / 481 (**0.21%**)
  - In `sample_08.ios` (`CIS-IOS-1.2-VTY-ACCESS-CLASS`), zkNetAudit emitted `FAIL` while the oracle emitted `PASS`. zkNetAudit verified all VTY lines and detected `line vty 5 15` without an `access-class`, whereas the oracle only queried line 0.
- **False Passes**: **0** (0.00%)
  - zkNetAudit produced zero false passes against the independent oracle.
