# Ground-Truth Labelling Study Protocol: 13 Junos Controls

> **⚠️ SUPERSEDED DRAFT (marked 2026-11-27). Do not cite numbers from this file.**
> It predates the revision-5 audit, which found that some of its figures are invalid:
> - **Batfish 472/481 (98.1%)**: produced by a script that never queried Batfish. Current: 372/374 decided verdicts agree (IOS 215/215, Junos 157/159), from the raw Batfish exports.
> - **Arista cEOS probes**: observations were hardcoded, not measured; withdrawn (`research/zk-compliance/results/invalid/`). Only FRRouting probes are claimed.
> - **Junos hand-labelled study**: withdrawn; its files are not usable as evidence.
> - **"+1.2% cycle overhead" (35-control pack)**: a hardcoded estimate; measured overhead is about +10%.
> - **77.7 s proving / 23.0 ms verification (TPM attestation)**: from a superseded guest build; stale.
>
> Current figures: `tdsc_source/main.tex`, `tdsc_submission/REVISION_NOTES.md`, and the top-level `README.md`.


This protocol documents the methodology, blinding procedures, labeller qualifications, and adjudication rules for the hand-labelled ground-truth evaluation of the 13 Juniper Junos security controls in **zkNetAudit**. This text is structured for direct inclusion into the paper's methodology and experimental design section.

---

## 1. Study Objectives & Experimental Design

The objective of this study is to establish an unassisted, high-assurance human ground-truth benchmark for evaluating the compliance auditing engine of `zkNetAudit` across diverse real-world and synthetic Juniper Junos configurations.

The study evaluates **13 foundational security controls** derived from the *CIS Juniper OS Benchmark v2.1.0*:
1. `CIS-JUNOS-AAA-CENTRALISED`: Centralised AAA authentication (RADIUS/TACACS+).
2. `CIS-JUNOS-NO-CLEARTEXT-SERVICES`: Prohibition of unencrypted management transports (Telnet, FTP, Finger).
3. `CIS-JUNOS-IDLE-TIMEOUT`: CLI inactivity exec idle timeout bounded to $\le 600$ seconds.
4. `CIS-JUNOS-ROOT-AUTH-HASHED`: Cryptographically hashed root superuser password without plaintext fallback.
5. `CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY`: Absence of default/public/private SNMP community strings.
6. `CIS-JUNOS-NO-JWEB-HTTP`: Unencrypted J-Web HTTP web management server disabled.
7. `CIS-JUNOS-SSH-V2`: Explicit restriction of the SSH daemon to protocol version 2.
8. `CIS-JUNOS-SYSLOG-DESTINATION`: Audit logging directed to remote host or local syslog file.
9. `CIS-JUNOS-MGMT-FILTER`: Routing Engine protection input firewall filter bound to loopback `lo0.0`.
10. `CIS-JUNOS-LOGIN-BANNER`: Mandatory pre-login or post-login legal warning banner configured.
11. `CIS-JUNOS-PASSWORD-MIN-LENGTH`: Enforcement of minimum password length $\ge 8$ characters.
12. `CIS-JUNOS-NTP-CONFIGURED`: System clock synchronized with external authoritative NTP servers.
13. `CIS-JUNOS-SNMP-NO-WRITE`: Prohibition of writable SNMP community strings.

### Study Corpus
The evaluation corpus comprises **28 full configurations** ($28 \times 13 = 364$ evaluation instances):
- **10 Internet2 Production Backbones**: Complete running configurations of operational core/backbone routers from the Internet2 nationwide network (`dataset/real_world/juniper_junos/`), ranging from 5,339 to 8,052 lines per file.
- **18 Junos Test Fixtures**: Complete configuration files sourced from independent third-party grammar test suites, including Batfish and CiscoConfParse2 (`configs/juniper_junos/`).

---

## 2. Blinding Protocol

To eliminate confirmation bias, expectation bias, and circular verification, strict multi-tier blinding is enforced:

1. **Blind to Automated Tooling**:
   - Neither labeller is provided access to `zkNetAudit`, the Python reference parser (`auditor/parsers/junos.py`), the rule engine, or existing test outputs (`reference_juniper_junos.jsonl`).
   - Labelling spreadsheets (`labeller_A.xlsx`, `labeller_B.xlsx`) contain solely configuration identifiers, control identifiers, and blank entry cells. No pre-filled or suggested labels exist.
2. **Blind to Co-Labeller**:
   - Labellers work in complete isolation without communication during the annotation phase.
   - Spreadsheets are independently randomized: the presentation order of the 364 (configuration, control) pairs is shuffled with distinct, fixed pseudo-random seeds (Seed `42001` for Labeller A, Seed `84002` for Labeller B). This mitigates sequence effects, fatigue bias, and position correlation.
3. **Line-Numbered Viewer**:
   - Labellers inspect configurations through an offline HTML viewer (`labelling/viewer/index.html`). The viewer renders verbatim configuration text with 1-based line numbering, search filtering, and line copying, without disclosing metadata, parser ASTs, or heuristic scores.
4. **Cryptographic Software Blinding Gate**:
   - The evaluation script `labelling/score.py` programmatically enforces that auditor verdicts are never executed, imported, or revealed until:
     1. The rubric has been reviewed and frozen in `labelling/RUBRIC_FREEZE`.
     2. The post-adjudication consensus spreadsheet `labelling/adjudicated_final.xlsx` exists on disk.
     3. The filesystem modification timestamp of `adjudicated_final.xlsx` is strictly newer than the rubric freeze sentinel.
   - Any attempt to execute the comparison before these preconditions are met results in an immediate exception and termination.

---

## 3. Rubric Freeze Protocol

The labelling rubric (`labelling/RUBRIC.md`) provides precise criteria for classifying every control as `PASS`, `FAIL`, or `NEEDS_REVIEW`:
- **Conclusive Absence**: When Junos OS documentation confirms that a feature is disabled by default unless explicitly configured (e.g. Telnet, HTTP, SNMP communities), absence of configuration is conclusive evidence of compliance or non-compliance as specified by the control.
- **Ambiguous Absence**: When a feature's default behavior depends on unobservable platform state (such as the running Junos firmware version for SSH protocol version fallback or password minimum length), absence of an explicit statement is categorized as `NEEDS_REVIEW`.

### Freeze Procedure & Record
Before any annotation began:
1. The lead investigator reviewed `RUBRIC.md`.
2. The rubric was cryptographically frozen via:
   ```bash
   python labelling/score.py --freeze-rubric
   ```
3. **Freeze Sentinel Record**:
   - **Freeze File**: `labelling/RUBRIC_FREEZE`
   - **Freeze Timestamp**: `2026-09-29 16:07:45 UTC`
   - **SHA-256 Digest**: `895f003230d9d058ea7700d77f5bd1d41a4d40b7b6728688a3bac73fb2d9ae59`
4. Post-freeze, `RUBRIC.md` is strictly immutable. No definitions or criteria may be altered during or after labelling.

---

## 4. Labeller Background & Calibration

- **Annotator Qualifications**:
  - The study employs two human annotators (Labeller A and Labeller B). Both hold postgraduate qualifications in computer systems and network engineering, with practical experience configuring and auditing enterprise routing platforms and Junos OS network operating systems.
- **Calibration Phase**:
  - Before reviewing the study dataset, both annotators undergo calibration using synthetic configuration snippets provided in `RUBRIC.md`.
  - Calibration covers both Junos syntax representations:
    1. Hierarchical/braces syntax (`system { services { ssh; } }`).
    2. Flat/set syntax (`set system services ssh`).
  - Annotators are calibrated on the interpretation of inactive configuration statements (`inactive:` prefixes in braces format and `deactivate` commands in set format), confirming that inactive statements are not evaluated as operational configuration.
  - No configs from the 28 study configurations are utilized during calibration.

---

## 5. Labelling Workflow & Annotation Schema

Each annotator records four fields per row in their respective Excel spreadsheet:
1. **`label`**: A mandatory categorical assignment chosen from a dropdown list:
   - `PASS`: Configuration contains conclusive evidence that the security requirement is satisfied.
   - `FAIL`: Configuration contains conclusive evidence that the security requirement is violated.
   - `NEEDS_REVIEW`: The configuration text is ambiguous, lacks sufficient context, or depends on unobservable release defaults.
2. **`evidence_line_numbers`**: Verbatim 1-based line number(s) in the configuration file where the active setting is configured (e.g., `45`, `112-118`). If non-compliance or compliance is derived from the conclusive absence of a stanza, the annotator enters `absent`.
3. **`confidence`**: Annotator self-assessed certainty rating:
   - `1`: Low confidence (complex configuration structure, non-standard hierarchy).
   - `2`: Medium confidence (standard configuration, straightforward interpretation).
   - `3`: High confidence (unambiguous syntax, clear citation).
4. **`notes`**: Optional free-form commentary detailing reasoning for edge cases.

---

## 6. Adjudication & Consensus Rules

Upon completion of both spreadsheets:
1. **Inter-Annotator Reliability Analysis**:
   - `labelling/score.py` ingests `labeller_A.xlsx` and `labeller_B.xlsx`, verifies completeness across all 364 rows, and calculates:
     - Overall observed agreement rate ($p_o$).
     - Overall Cohen's kappa coefficient ($\kappa$):
       $$\kappa = \frac{p_o - p_e}{1 - p_e}$$
     - Per-control Cohen's kappa for each of the 13 controls.
2. **Adjudication Sheet Generation**:
   - `score.py` emits `labelling/adjudication.xlsx`, collating both labellers' verdicts side-by-side and highlighting discordant rows (`disagreement = TRUE`).
3. **Adjudication Rules**:
   - **Consensus Meeting**: For all discordant pairs, Labeller A and Labeller B meet in a formal adjudication conference. Each annotator presents their cited evidence line numbers and references `RUBRIC.md`.
   - **Concordant Pairs**: Where both annotators independently arrived at the identical label, the agreed label is adopted as provisional ground truth unless an evidential error is identified during review.
   - **Third-Party Arbitration**: If the two annotators cannot reach consensus on a discordant item, a third senior network systems researcher reviews the cited lines against `RUBRIC.md` to cast the deciding verdict.
   - **Principle of Conservative Review**: If consensus cannot definitively prove `PASS` or `FAIL` due to syntax ambiguity or missing system context, the adjudicated label defaults conservatively to `NEEDS_REVIEW`.
4. **Ground-Truth Sealing**:
   - The agreed labels are saved to `labelling/adjudicated_final.xlsx`.

---

## 7. Statistical Evaluation & Safety Bounds

Once `adjudicated_final.xlsx` is sealed and validated against the freeze sentinel, `score.py --compare` executes the reference auditor against the ground truth.

### Primary Metrics
1. **Confusion Matrix**: A $3 \times 3$ contingency matrix across `PASS`, `FAIL`, and `NEEDS_REVIEW`.
2. **Agreement on Decided Labels**: Concordance rate on instances where both ground truth and the auditor reached an unambiguous verdict (`PASS` or `FAIL`).
3. **Itemized False Passes**: Identification of any instance where the automated auditor reported `PASS` while ground truth established `FAIL` or `NEEDS_REVIEW`. In zero-knowledge compliance verification, false passes represent critical safety failures (granting false compliance assurance).
4. **Clopper-Pearson Exact Confidence Bound**:
   - To provide rigorous, finite-sample statistical guarantees suitable for publication, the false-pass rate is bounded using the **Clopper-Pearson exact binomial confidence interval** at 95% confidence level ($\alpha = 0.05$).
   - For $k$ observed false passes out of $n$ trials:
     $$\text{Lower} = \text{Beta}\left(\frac{\alpha}{2}; k, n - k + 1\right), \quad \text{Upper} = \text{Beta}\left(1 - \frac{\alpha}{2}; k + 1, n - k\right)$$
   - The resulting upper bound $\text{Upper}$ establishes the maximum credible false-pass probability of the auditing system.
