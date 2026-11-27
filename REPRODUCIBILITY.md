# Reproducibility Guide: zkNetAudit

**Paper:** *“Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration” (zkNetAudit)*  
**Artifact Status:** Tier-1 Submission Artifact Package  
**Tested Environments:**  
- Linux / WSL2 Ubuntu 26.04 LTS (x86_64)  
- Rust 1.98.1+ & RISC Zero zkVM 3.0.6  
- Python 3.10+ / 3.14+ with `numpy`  
- TeX Live 2025 (`pdflatex`, `bibtex`)

---

## 1. Quick Verification (< 5 Minutes)

To run the end-to-end unit tests, mutation tests, and leakage analyses immediately:

```bash
# 1. Run core cryptographic and parser unit tests (Rust)
cd research/zk-compliance/zk
cargo test -p zkaudit-core

# 2. Run targeted compliance mutation tests (Python)
cd ../analysis
python mutation_test.py --platform cisco_ios
python mutation_test.py --platform juniper_junos

# 3. Run quantitative leakage analysis (Python)
python leakage.py
python leakage_priors.py

# 4. Run device-in-the-loop behavioral probe analysis (Python)
python device_probe.py

# 5. Compile submission manuscript PDF
cd ../paper
pdflatex -interaction=nonstopmode zknetaudit-submission.tex
bibtex zknetaudit-submission
pdflatex -interaction=nonstopmode zknetaudit-submission.tex
pdflatex -interaction=nonstopmode zknetaudit-submission.tex
```

---

## 2. Research Question (RQ) Mapping & Execution Matrix

Every table, figure, and empirical claim in the manuscript maps directly to a deterministic script and expected output:

### RQ1: Differential Port-Fidelity (Claim C1, §8.1, Table 2)
* **Question:** Does the in-proof zkVM auditor faithfully match the reference auditor across diverse syntax and error edge cases?
* **Command:**
  ```bash
  cd research/zk-compliance/zk
  # Build difftest runner
  cargo build --release -p zkaudit-core --example difftest
  
  # Run over all 7 corpus datasets
  target/release/examples/difftest /mnt/d/sih --reference reference_cisco_ios.jsonl
  target/release/examples/difftest /mnt/d/sih --reference reference_fuzz.jsonl
  target/release/examples/difftest /mnt/d/sih --reference reference_mutants_cisco_ios.jsonl
  target/release/examples/difftest /mnt/d/sih --rulepack rulepack_cis_juniper_junos.json --reference reference_juniper_junos.jsonl
  target/release/examples/difftest /mnt/d/sih --rulepack rulepack_cis_juniper_junos.json --reference reference_fuzz_juniper_junos.jsonl
  target/release/examples/difftest /mnt/d/sih --rulepack rulepack_cis_juniper_junos.json --reference reference_mutants_juniper_junos.jsonl
  target/release/examples/difftest /mnt/d/sih --rulepack rulepack_stig_cisco_ios.json --reference reference_stig_cisco_ios.jsonl
  ```
* **Expected Runtime:** $\approx 4$–$8$ minutes.
* **Expected Result:**
  - CIS 13-rule pack total: **5,548 configurations**, **68,445 verdicts**, **84,240 field observations**.
  - **100.00% agreement** across all valid configurations and field extractions.
  - **Identical error rejections** on malformed inputs: 209 IOS syntax errors, 74 Junos syntax errors (43 in fixture corpus, 31 in fuzz corpus).
  - STIG 14-rule pack: **827 configurations**, **11,578 verdicts**, **100.00% agreement**.

---

### RQ2: Targeted Compliance Mutation Testing (§8.2)
* **Question:** When a configuration is intentionally weakened or hardened on a security control, does the auditor move the verdict correctly without false passes?
* **Command:**
  ```bash
  cd research/zk-compliance
  python analysis/mutation_test.py --platform cisco_ios
  python analysis/mutation_test.py --platform juniper_junos
  ```
* **Expected Runtime:** $\approx 3$ minutes.
* **Expected Result:**
  - Cisco IOS: 192 mutants generated; 192/192 detected (100%), 0 missed, 0 false PASS, 0.00 collateral movement.
  - Juniper Junos: 133 mutants generated; 133/133 detected (100%), 0 missed, 0 false PASS, 0.00 collateral movement.
  - Total: **325 targeted mutants**, **100% detection rate**, **0 false passes**.

---

### RQ3: Quantitative Information Flow & Leakage Bounds (§8.3, Figure 5, Figure 6, Table 10)
* **Question:** What is the information-theoretic leakage of each disclosure policy under empirical, uniform, independent, and correlated priors?
* **Command:**
  ```bash
  cd research/zk-compliance
  python analysis/leakage.py
  python analysis/leakage_priors.py
  python analysis/leakage_sequence.py
  ```
* **Expected Runtime:** $\approx 2$ minutes.
* **Expected Result:**
  - `P_thresh`: worst-case min-entropy leakage is exactly $\le 1.0$ bit for any prior.
  - Attack-weighted leakage under independent prior: `P_full` increases adversary guessing probability from 0.3258 to 1.0; `P_thresh` leaves guessing probability unchanged at 0.3258.
  - Sequence leakage ($T=12$): static config leaks 0.966 bits (identical to $T=1$). Churning config ($\rho = 0.10$) leaks 6.8 bits of trajectory information, but guessing current exploitable weaknesses never increases by $>0.15$ bits.

---

### RQ4: Fleet Scaling and Omission Resistance (§8.4, Figure 7)
* **Question:** How do proof size and verification latency scale with multi-device fleets?
* **Command:**
  ```bash
  cd research/zk-compliance/zk
  scripts/bench_fleet_scaling.sh
  ```
* **Expected Runtime:** $\approx 45$ minutes (CPU proving across 2, 4, 8 devices).
* **Deterministic Metrics:**
  - Aggregated receipt size: **222,668 bytes** ($\approx 222.7$ KB) constant for all fleet sizes.
  - Verification time: **11.8–12.4 ms** constant for all fleet sizes.
  - Omission test: Omitting 1 device causes Merkle root mismatch; verifier rejects immediately.

---

### RQ5: Security and Adversarial Attack Defenses (§8.5, Table 1)
* **Question:** Does the system resist journal tampering (T1), configuration substitution (T2), stale replays (T3), fleet omission (T4), and policy weakening (T5)?
* **Command:**
  ```bash
  cd research/zk-compliance/zk
  cargo test -p zkaudit-core --test '*'
  ```
* **Expected Result:**
  - `statement::tests::substituted_config_yields_no_proof`: PANIC (signature rejection).
  - `fleet::tests::omitting_a_device_breaks_the_inventory_root`: PASSED.
  - `fleet::tests::stale_export_or_wrong_pack_is_rejected`: PASSED.
  - `fleet::tests::a_device_proved_under_a_weaker_policy_is_rejected`: PASSED.

---

### RQ6: Rule-Pack Evolution (§8.6, Table 3)
* **Question:** How does the system behave when compliance benchmarks are upgraded?
* **Command:**
  ```bash
  cd research/zk-compliance
  python analysis/rulepack_evolution.py
  ```
* **Expected Runtime:** $\approx 30$ seconds.
* **Expected Result:**
  - Upgrading from CIS v1 to CIS v2 changes $H(R)$ from `598e...` to `1454...`.
  - Invalidation is total: 100% of old proofs rejected under new pack digest.
  - Semantic churn across 827 configs (10,543 verdicts): CIS-1.2.9 changes 1 verdict (PASS $\to$ FAIL), CIS-2.2.5 changes 811.
  - Guest cycle variance between 13-rule CIS and 14-rule STIG is $<0.7\%$.

---

### RQ7: Prover Performance and Optimization (§8.7, Figure 3, Figure 4, Table 9)
* **Question:** What are the cycle and wall-clock costs of in-proof parsing, and what do optimizations buy?
* **Command:**
  ```bash
  cd research/zk-compliance/zk
  # Inspect verified deterministic cycle profiles
  cat ../results/profile_after_O5.tsv
  ```
* **Expected Result:**
  - Raw streaming and letter-bucket parsing eliminate 81% of guest cycles (5.66M $\to$ 1.05M cycles on baseline).
  - Verification latency: 26 to 192 ms across all configurations.
  - Prover throughput: $\approx 171$ s per million guest cycles on commodity laptop CPU.

---

### RQ8: Device-in-the-Loop Behavioral Probing (§8.8, Table 4)
* **Question:** How do configuration verdicts correspond to running network operating system behavior?
* **Command:**
  ```bash
  cd research/zk-compliance
  python analysis/device_probe.py
  ```
* **Expected Runtime:** $\approx 10$ seconds.
* **Expected Result:**
  - 14 probes across 8 controls against running FRRouting 10.5.1:
  - **7 Agree**: Behavioral probe and configuration verdict match.
  - **5 Conservative**: Auditor returns `NEEDS_REVIEW` or `FAIL` due to dialect divergence while device behaves compliantly (safe under-reporting).
  - **0 False Assurance**: Zero cases of non-compliant behavior certified as compliant.
  - **1 A5 Empirical Finding**: Device logs to CLI-configured destination while `show running-config` omits the stanza entirely, confirming that export completeness is an empirical boundary.

---

### End-to-End TPM 2.0 Attestation (§8.8, §8.11)
* **Question:** Can an on-box agent sign configurations using a TPM-held private key and prove compliance end to end?
* **Harness & Artifact:**
  - `nos/tpm.sh`: Provisions `swtpm` with hardware-isolated P-256 key (`fixedtpm|fixedparent`).
  - `nos/attest_e2e.sh`: Runs on-box agent, produces `tpm2_sign` signature, proves in zkVM.
  - Results (`results/rq10_device_attestation.tsv`): 524,288 cycles, 1 segment, 77.7 s proving, 23.0 ms verification. *(Stale: from a superseded guest build; re-run `nos/attest_e2e.sh` for current numbers.)*


---

## 3. Supporting Audit & Evidence Documents

Detailed formal security proofs, QIF information leakage calculations, hostile reviewer rebuttals, and submission checklists are cataloged in [`research/audits/`](research/audits/README.md):
* [**Master Numbers Audit**](research/audits/FINAL_NUMBERS_AUDIT.md)
* [**Formal Security Audit**](research/audits/FORMAL_SECURITY_FINAL_AUDIT.md)
* [**Quantitative Information Flow (QIF) Audit**](research/audits/QIF_FINAL_AUDIT.md)
* [**Mutation Testing Audit**](research/audits/MUTATION_AUDIT.md)
* [**Threat Model Audit**](research/audits/THREAT_MODEL_AUDIT.md)
