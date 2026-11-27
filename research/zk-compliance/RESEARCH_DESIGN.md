# Compliance Without Disclosure

**Zero-knowledge attestation of network device configuration compliance**

System name: `zkNetAudit` (collision check completed: clean, zero collisions across academic literature and software registries).
Status: finalized design, pre-submission (2026-09-25).

---

## 1. The problem in one paragraph

Regulators, auditors, cyber-insurers and enterprise customers increasingly demand proof that an
operator's routers, switches and firewalls meet a hardening baseline (CIS, DISA STIG, sectoral
rules). Today the operator has two options, and both are bad. **Hand over the configurations.**
These contain credential hashes, SNMP communities, the internal address plan, ACLs and the
management topology, so the operator ends up disclosing its own attack map to a third party.
**Or self-attest.** That is unverifiable, and it is exactly what fails in practice. A third option
has not existed: *prove* that the device's real configuration satisfies a public rule pack while
revealing nothing else.

There is a second, less obvious problem. **A compliance report is itself an attack map.** A
per-control FAIL list ("telnet enabled on VTY", "SNMP community `public`") tells whoever reads it
exactly where to strike. Minimising what the *verdict* discloses matters as much as hiding the
config.

## 2. Contributions (the claims the paper must defend)

| # | Contribution | Why it is not "just run the auditor in a zkVM" |
|---|---|---|
| C1 | **A system for zero-knowledge proofs of network configuration compliance** against public, hash-identified rule packs, over raw vendor configs parsed *inside* the proof. | Prior ZK compliance work (SBOMs, ML pipelines) proves predicates over *structured* data. Here the witness is heterogeneous, vendor-specific text, and the parser is part of the trusted statement. |
| C2 | **Provenance binding**: the proof covers the configuration the *device* is running, not a file the operator chose to submit. Tiered binding: L0 commitment only, L1 device-signed export, L2 notarised fetch over RESTCONF/gNMI TLS. | Without binding, ZK proves "some compliant config exists", which is worthless. Binding also makes the auditor's closed-world absence reasoning sound, because a device-signed *complete* running-config removes the partial-excerpt problem (see the README's "Input assumption"). |
| C3 | **Sound three-valued verdicts in ZK**: the statement certifies Kleene semantics, so missing evidence can never be laundered into PASS. `NEEDS_REVIEW` is a first-class, provable output. | Existing ZK compliance statements are boolean. A boolean statement over incomplete evidence silently certifies false assurance. |
| C4 | **Minimum-disclosure compliance**: a family of disclosure policies (full verdicts → counts → thresholds → non-regression → selective evidence opening) with a **quantitative leakage analysis** using a verdict prior estimated from a real-config corpus. | Nobody has quantified how much a compliance *report* leaks, or designed outputs that minimise it. This is a new security question, not an engineering task. |
| C5 | **Fleet attestation**: aggregate per-device proofs into one succinct proof over a committed device inventory, so operators cannot cherry-pick the compliant devices. | Recursion/composition applied to a real completeness threat (T4). |
| C6 | **Evaluation** on a corpus of third-party configs: cost, fidelity to the reference auditor, leakage, fleet scaling. | Grounded in data, not a toy. |

C1–C4 are the paper. C5 is strong-to-have. The L2 part of C2 is a stretch goal.

## 3. Parties and trust

```
 Rule publisher ──(public rule pack R, H(R))──────────────────────────┐
                                                                       ▼
 Device(s) ──signed running-config──► Operator / Prover ──proof π, output O──► Verifier
  (root of trust:                       (runs zkVM guest:                     (regulator, insurer,
   TPM / secure element /                parse → evaluate → disclose)          customer, auditor)
   on-box agent)
```

- **Rule publisher**: CIS, a regulator, or the verifier. Publishes a canonical rule pack; its hash is a public input.
- **Device**: the only party trusted about *what configuration is running*. Trust anchor: an attestation key in a TPM/secure element, or an on-box agent (EOS, SONiC and IOS-XE guest shell all run Linux) holding a device key.
- **Prover (operator)**: fully untrusted by the verifier. May lie, substitute configs, replay, cherry-pick.
- **Verifier**: honest-but-curious. Wants the compliance result and must learn nothing else.

## 4. Threat model

| ID | Adversary goal | Mitigation |
|---|---|---|
| T1 | Prover claims PASS without it being true | zkVM soundness: the output is the correct execution of the published guest on the witness. |
| T2 | Prover substitutes a clean config that no device runs | Device signature over the config, verified inside the guest (L1), or notarised fetch (L2). |
| T3 | Prover replays an old compliant config | Verifier nonce + timestamp inside the device-signed message. |
| T4 | Prover omits non-compliant devices from a fleet claim | Proof is over a committed inventory root; the verifier knows the inventory size or the registered keys. |
| T5 | Prover uses a weaker rule pack | `H(R)` is a public input; the verifier checks it against the published pack. |
| T6 | Prover exploits parser/device semantic gaps (config means something different on the device than in the auditor) | **Out of scope here; the subject of the companion evasion paper.** Partially bounded by C3 soundness. |
| T7 | Verifier learns configuration contents | Zero knowledge of the proof; salted commitments; no config hash exposed in clear. |
| T8 | Verifier infers weaknesses from outputs over time (differencing) | Disclosure policies (C4) and leakage accounting across attestation sequences. |

Explicit assumptions: zkVM soundness and zero knowledge; device key integrity; correctness of the
reference parser *as a specification* (the guest proves "this auditor says X", not "the device
behaves as X"; see T6).

## 5. The statement being proven

Public inputs: rule-pack hash `H(R)`, disclosure policy id `P`, device public key `pk` (or an
inventory root `ρ` for fleets), verifier nonce `N`, time window `W`.

Private witness: configuration text `C`, device signature `σ`, commitment salt `s`.

The guest proves:

```
∃ C, σ, s :
    SigVerify(pk, σ, H(C) ‖ N ‖ t)  ∧  t ∈ W              -- provenance + freshness (T2, T3)
  ∧ B   = Parse_vendor(C)                                  -- vendor-neutral baseline
  ∧ V   = Evaluate_Kleene(R, B) ∈ {PASS, FAIL, REVIEW}^k   -- sound three-valued verdicts (C3)
  ∧ O   = P(V)                                             -- disclosure policy (C4)
  ∧ com = Commit(C; s)                                     -- hiding commitment, for later opening
```

Journal (public output): `(H(R), P, pk | ρ, N, O, com)`.

Design notes:
- **Never expose `H(C)` unsalted.** Configs of templated fleets are low-entropy. Per-line commitments (for selective opening) must be *salted per leaf*, otherwise `transport input ssh` is brute-forceable from its hash.
- **Absence is the expensive part.** Proving a line *exists* can be done with a Merkle membership proof. Proving a line is *absent* (the core of "no telnet", "no `public` community") needs a full scan, or a sorted commitment that supports non-membership and prefix-range proofs. This is an optimisation direction (§8) and a nice observation in its own right.

## 6. Disclosure policies (C4)

| Policy | Output `O` | Verifier learns | Intended use |
|---|---|---|---|
| `P_full` | per-control verdict vector | every weakness (but no config) | internal audit today, without sharing configs |
| `P_count` | (#PASS, #FAIL, #REVIEW) | aggregate posture | dashboards, benchmarking |
| `P_thresh(τ, crit)` | 1 bit: all critical controls PASS ∧ PASS-rate ≥ τ | one bit + the public policy | insurance underwriting, customer due diligence |
| `P_nonreg` | 1 bit: no control regressed vs. the previously committed config `com_prev` | whether posture regressed | continuous monitoring without disclosure |
| `P_open(S)` | verdicts plus salted evidence lines for controls in set `S`, with Merkle openings against `com` | chosen evidence only | dispute resolution / auditor under NDA |

`REVIEW` handling must be explicit in every policy (e.g. counted as not-PASS in `P_thresh`). That is
where C3 bites: unknowns cannot be silently promoted.

**Leakage analysis.** Estimate a prior over verdict vectors `V` from the corpus (§7). For each
policy compute Shannon leakage `I(V; O)` and min-entropy leakage (Smith, FoSSaCS 2009), plus an
*attack-weighted* leakage in which each control carries an attacker-utility weight (telnet FAIL is
a direct access vector; banner FAIL is not). Then analyse **sequences** `O_1..O_t` for differencing
leakage when the same fleet is re-attested.

## 7. Evaluation plan

| RQ | Question | Method | Metric |
|---|---|---|---|
| RQ1 | Is it practical? | Prove each config in the corpus on commodity hardware (this laptop: Ryzen 7 250, 16 threads, 15 GB RAM, CPU proving) | cycles, prove time, peak RAM, proof size, verify time vs. config size |
| RQ2 | Is the in-proof auditor faithful? | Differential test: Rust guest vs. the Python reference auditor on every config | verdict agreement %; every disagreement triaged |
| RQ3 | How much does each disclosure policy leak? | Verdict prior from the corpus; §6 metrics | bits leaked per policy; attack-weighted leakage |
| RQ4 | Does fleet attestation scale? | Composition over N devices, N ∈ {1, 10, 100, 1000} | aggregate prove time, constant proof size |
| RQ5 | Is it secure? | Argue T1–T8; negative tests: tampered config, wrong key, stale nonce, swapped rule pack, dropped device | all rejected |
| RQ6 | Where does the cost go? | Cycle profiling (parse vs. evaluate vs. hashing vs. signature) | breakdown; effect of optimisations |

**Corpus.** Measured by `reference/export_reference.py` on 2026-09-21. Every result must be
reported per class, never pooled:

| Class | n | Source | Size | Use |
|---|---|---|---|---|
| `real_production` | 16 IOS | Stanford campus backbone (NSDI '12/'13 datasets), `dataset/real_world/cisco_ios/` | 395–2,669 lines | RQ1 cost, RQ3 leakage prior, headline numbers |
| `real_production` | 10 Junos | Internet2 backbone (Config2Spec, NSDI '20), `dataset/real_world/juniper_junos/` | up to 5,338 lines | second vendor, scaling |
| `full_config` | 21 IOS | third-party fixtures (Batfish example networks, ciscoconfparse2) | 79–596 lines | RQ1/RQ2 supplement |
| `fragment` | 790 IOS | `configs/cisco_ios/`: ntc-templates `show` output, Batfish grammar snippets | median ~18 lines | RQ2 fidelity/robustness only |

Caveat: 594 of the 811 files in `configs/cisco_ios/` are not detected as any vendor, and most are
not configurations at all. The corpus of real, complete configs is small (26 devices). That is
enough to establish feasibility and cost, but the leakage prior (RQ3) needs more complete configs
or an explicitly synthetic prior, reported as such.

**Baselines.** (a) Plaintext audit (the Python auditor): the cost floor with zero privacy.
(b) Full-disclosure ZK (`P_full`) vs. minimal-disclosure policies. (c) Optionally a TEE design
(SGX/SEV) as the alternative trust model, discussed rather than built.

## 8. Implementation plan

```
research/zk-compliance/
  RESEARCH_DESIGN.md        this file
  reference/                Python: canonical rule pack + reference verdicts (RQ2 oracle)
  zk/                       Rust workspace (RISC Zero)
    core/                   config parser (IOS first), baseline, Kleene evaluator, policies
    methods/guest/          zkVM guest: verify sig → parse → evaluate → disclose → commit
    host/                   prover + verifier CLIs, benchmarks
```

- **zkVM: RISC Zero.** Mature Rust toolchain, dev mode for fast iteration, accelerated SHA-256
  and ECDSA, receipt composition for fleets, and Groth16 wrapping for succinct proofs (needs
  Docker, which is available). Linux/macOS only, so the prover runs in **WSL2 Ubuntu**. SP1 is the
  fallback and can be a comparison point in RQ1.
- **Port scope for the first vendor (Cisco IOS):** `auditor/parsers/cisco_ios.py` (618 lines),
  `auditor/models/{baseline,observation,rule}.py`, `auditor/engine/{conditions,evaluator}.py`,
  and the 13 controls in `auditor/rules/security_controls.json`. That is roughly 1.5k lines of
  Python, a few hundred of which matter for the 13 controls. No regex in the guest; a hand-written
  line scanner keeps cycle counts low.
- **Device binding, L1 prototype:** an ECDSA P-256 signature (the TPM 2.0 native curve) over
  `H(C) ‖ N ‖ t`, verified in the guest. Demonstrate with a software key first, then with an
  on-box agent on an emulated EOS or SONiC device.
- **L2 (stretch):** notarised retrieval of the running config over RESTCONF/gNMI TLS, in the style
  of DECO (CCS 2020) / TLSNotary. This needs no device modification, just existing TLS
  management endpoints.

## 9. Milestones and the kill test

| Week | Deliverable | Gate |
|---|---|---|
| 1 | Reference oracle exported; Rust core parses IOS and evaluates the 13 controls natively | **≥ 99% verdict agreement with Python on the IOS corpus** |
| 2 | Guest runs in dev mode; first real proof on this laptop | **Typical config proves in < 5 min using < 12 GB RAM**, or else switch prover/strategy |
| 3–4 | L1 device signature + nonce; disclosure policies `P_count`, `P_thresh`, `P_nonreg` | negative tests (RQ5) pass |
| 5–6 | Second vendor (Junos or EOS); fleet composition | RQ4 numbers |
| 7 | Leakage analysis (RQ3) | numbers + formal definitions |
| 8–9 | Optimisations: sorted commitments for absence proofs, cycle profiling (RQ6) | measured speedups |
| 10 | L2 feasibility (stretch) | go/no-go |
| 11–14 | Writing, artifact packaging (aim for artifact-evaluation badges) | submission |

The weeks 1–2 gates are the kill test. If both pass, the paper is viable. If proving cost fails,
the fallback is to prove over a pre-tokenised line commitment and move parsing cost out of the hot
path.

## 10. Related work: what we must cite and how we differ

| Work | What it does | Difference |
|---|---|---|
| SPIDeR (Zhao et al., SIGCOMM 2012) | Verifiable, private interdomain routing decisions | BGP routing promises, not device hardening compliance |
| IVeri; Seagull (arXiv 2402.08956) | MPC-based private interdomain (BGP) configuration verification | MPC among ASes over routing; no rule packs, no device binding, no disclosure policy |
| Zero-Knowledge Middleboxes (Grubbs et al., USENIX Security 2022) | Prove encrypted *traffic* complies with policy | Traffic, not configuration |
| zkSTAR (arXiv 2510.23060) | ZK attack-detection compliance over ICS time series | Time series, not configuration |
| VeriSBOM (arXiv 2602.13682), zkSBOM (arXiv 2605.00076), TrustBOM (arXiv 2609.21419) | ZK / confidential SBOM policy checks | Structured dependency data; no parsing of vendor text, no provenance from a live device |
| ZKMLOps (arXiv 2510.26576); ZK business processes (arXiv 2509.20300) | ZK compliance for ML pipelines / business processes | Different domain; boolean statements |
| IETF RATS TPM-based Network Device Remote Integrity Verification | Attests which *software* a network device runs | Does not evaluate configuration against a benchmark; a building block for L1 |
| DECO (Zhang et al., CCS 2020), TLSNotary | Prove data came from a TLS server | Building block for L2 |
| Batfish; Nessus config audits; CIS-CAT | Plaintext config analysis / compliance | No privacy; this work's functional baseline |
| Compliance Cautions (Stevens et al., NDSS 2020) | Security flaws in compliance standards | Motivation: compliance ≠ security; we address disclosure |

Before submission, run a systematic sweep of Google Scholar, ACM DL, IEEE Xplore and IACR ePrint,
plus the last three years of CCS, USENIX Security, NDSS, S&P, PETS, NSDI and SIGCOMM. The claim to
write is "to our knowledge, the first", never "the first".

## 11. Results log

### RQ2: fidelity of the Rust guest core to the Python reference (2026-09-21)

`zk/core` (IOS parser + Kleene evaluator, `no_std`) vs. the Python auditor, compared on every
observation (detected / unsupported / value / line number) and every verdict:

| Corpus | Configs | Verdicts agree | Fields agree | Line-number diffs | Parse-error parity |
|---|---|---|---|---|---|
| real_production (Stanford) | 16 | 208 / 208 | 256 / 256 | 0 | n/a |
| full_config | 21 | 273 / 273 | 336 / 336 | 0 | n/a |
| fragment | 790 | 10,270 / 10,270 | 12,640 / 12,640 | 0 | n/a |
| adversarial fuzz (`reference/fuzz_reference.py`, seed 20260921) | 2,000 | 23,283 / 23,283 | 28,656 / 28,656 | 0 | 209 / 209 |

**Second vendor (2026-09-23).** The Juniper Junos parser (both `set` and braces formats,
`deactivate` / `inactive:` semantics, `shlex` tokenisation, path-sensitive statement meanings) was
ported and matched the reference on the first run:

| Corpus | Configs | Verdicts | Fields | Parse-error parity |
|---|---|---|---|---|
| Internet2 backbone (real) | 10 | 130 / 130 | 160 / 160 | n/a |
| Full third-party configs | 18 | 234 / 234 | 288 / 288 | n/a |
| Fragments | 368 | 4,225 / 4,225 | 5,200 / 5,200 | 43 / 43 |

The CIS Junos pack reads the *same sixteen baseline fields* as the IOS pack, which is the concrete
evidence that the vendor-neutral model is not Cisco-shaped: two unrelated configuration languages,
one statement, one engine, one proof pipeline. The rule pack's `platform` selects the in-proof
parser, and since `H(R)` is a public input, a prover cannot substitute a more forgiving one.

The fuzz corpus earned its keep. The first run disagreed on 160 fields: Python's `re` under `(?i)`
matches `İ` (U+0130) and `ı` (U+0131) against ASCII `i`, and Rust's `to_lowercase` does not. The
fix encodes sre's exact equivalence set for ASCII pattern letters (`pytext::ci_eq`). This is worth
a paragraph in the paper: an in-proof re-implementation is only as trustworthy as its differential
testing, and naive testing on benign configs would have missed it.

Porting also surfaced a **false PASS in the reference auditor**: an interface-level `logging event
link-status` (or `logging snmp-authfail`) is read as a syslog host, so CIS-IOS-2.2.2-2.2.4 passes on
a device with no log destination. It is reproduced bug-for-bug in the guest for now and must be
fixed in both implementations together. It does not occur in the 16 real configs.

### RQ1 (preliminary): guest cycle counts, executor only

16 real Stanford configs, policy `full`, 1M-cycle segments (po2 20): 2.7M cycles (8 KB, 396 lines)
to 18.0M cycles (77 KB, 2,669 lines), about 230 cycles per byte, 3–19 segments.

### C2 / RQ5: device binding (L1), first results

Protocol run end to end with the host CLI: `device-keygen` (enrol a P-256 key), verifier-issued
32-byte nonce, `device-export` (the on-box agent signs `DEVICE_DOMAIN ‖ nonce ‖ timestamp ‖
SHA-256(config)`), then `prove` / `verify --expect-device --expect-nonce --max-age`.

* **Cost:** verifying the device's ECDSA P-256 signature in the guest (RISC Zero's accelerated
  `p256` 0.13.2) adds **234,562 cycles** (2,666,060 → 2,900,622 on `bbrb_rtr.cfg`, +8.8%). For
  larger configs the relative cost shrinks, since it is constant per config.
* **T2 (substituted config):** appending `aaa new-model` to the signed config (which would flip the
  AAA control to PASS) makes the guest reject: "device signature does not verify", so no proof
  exists.

### RQ1: proving on the development laptop (Ryzen 7 250, WSL2 capped at ~7.5 GB)

* po2 20 (1M-cycle segments): **out of memory**. `r0vm` was OOM-killed at 7.2 GB resident
  after about 5 minutes on the smallest real config. The WSL VM became unstable and needed
  `wsl --shutdown`. Proving at po2 20 needs more than 7.5 GB.
* **First complete proof** (unoptimised guest, po2 19, device-bound L1, `bbrb_rtr.cfg`, 8.4 KB):
  3,407,872 total cycles (2,900,622 user + 207,302 paging), 7 segments, **prove 968 s**,
  peak RSS 4.7 GB, **verify 124 ms**, composite seal 1.86 MB. The journal matched native execution.
  The laptop proves only about 3.5K cycles/s, which misses the 5-minute gate by about 3×.

### RQ6: where the cycles go, and what removed them

Per-phase cycle counts come from the guest's profiling marks (`zkaudit execute`, raw TSVs in
`results/`). Before optimising, `bbrb_rtr.cfg` (L1, serde transport, 2.91M cycles) split into:
input deserialisation **1.25M (43%)**, config parse **1.17M (40%)**, ECDSA P-256 0.21M, rule-pack
JSON 0.20M, commitment + evaluation + journal about 0.07M.

| Optimisation | What changed | Effect |
|---|---|---|
| O1 raw input frames | Rule pack and config sent as length-prefixed raw frames instead of through the zkVM serde codec, which widens every byte to a 32-bit word | input phase 1,247,153 → 23,181 cycles (−98%) |
| O2 parser | Byte-level `splitlines`; indent counts only leading whitespace; lines bucketed by the `(?i)` letter of their first character so each of the 13 searches scans one bucket instead of every line | parse 2.8–2.9× faster (bbrb 1.17M → 0.40M; yoza 8.59M → 3.03M) |
| O3 compiled rule pack | The guest decodes a postcard encoding of the pack instead of parsing JSON. `H(R)` becomes SHA-256 of the compiled bytes, derived from the published JSON with `zkaudit rulepack-hash` (CIS IOS pack: `9c29c664…5add9`) | rule-pack phase 204,536 → 44,728 cycles (−78%) |
| O4 single config hash | Commitment is `SHA-256(DOMAIN ‖ salt ‖ SHA-256(config))`, reusing the hash the device signature needs; no copy of the config into a preimage | commit phase −51% (bbrb 26.6K → 13.0K; yoza 204K → 88K) |

After O1–O4, L0 executor totals: bbrb **499K** (was 2.67M originally), yoza **3.11M** (was 17.99M).
Parser sub-phases for bbrb / yoza: UTF-8 validation 51K / 462K, line index 150K / 1.18M, VTY 2K / 2K,
setting searches 148K / 1.05M, SNMP+logging+NTP 43K / 230K.

**Negative result, O5 (reverted):** an ASCII fast path for keyword matching (check the text prefix is
ASCII, then compare bytes) and for line splitting made parsing **6% slower** (bbrb 394,840 → 418,451).
Nearly every keyword check fails on its first or second character, so scanning the whole prefix for
ASCII first costs more than the early-exit character loop it replaced. Worth a sentence in the paper:
zkVM cost models punish work that native intuition treats as free.

### RQ6, second vendor: Junos costs and O6

Real Internet2 configurations are 2–6× larger than the Stanford IOS ones (156–443 KB, 5,339–14,760
lines), and parsing was **98%** of guest cycles. Two experiments:

**Negative result, O6a (reverted): interning.** Replacing statement paths (`Vec<String>`) with
interned word ids (`Vec<u32>` plus a `BTreeMap` symbol table) made it **13–22% slower** (salt
14.9M → 16.8M; chic 42.3M → 51.8M). The zkVM's guest allocator is a bump allocator that never
frees, so allocation is close to free while the interner's map lookups cost real string
comparisons. The usual "avoid allocation" instinct is inverted here, which is a point worth making
in the paper: optimising for a zkVM means optimising *instructions*, not memory traffic.

**O6b (kept): drop statements nobody queries.** Every `find`/`first` prefix in the Junos parser
starts with `system`, `snmp`, or `interfaces lo0`, yet a backbone configuration is mostly
`protocols`, `policy-options`, `firewall` and non-loopback interfaces. Rejecting those roots as the
file is read — from the raw text before tokenising, and from the brace stack for leaves inside an
unqueried block — halves the work:

| Config | Size | Original | + filter | + early reject | Segments |
|---|---|---|---|---|---|
| salt | 156 KB | 14.9M | 12.8M | **8.2M** | 17 → 9 |
| atla | 252 KB | 23.8M | 20.3M | **12.4M** | 30 → 14 |
| chic | 440 KB | 42.3M | 35.6M | **21.4M** | 70 → 23 |
| losa | 443 KB | 42.5M | 36.2M | **22.1M** | 71 → 24 |

Cycles fall ~45–49% and segments ~65%, because the dropped statements also shrink the guest's
memory footprint and with it the paging cycles. Fidelity stayed at 100% on both Junos corpora
after each change; the filter is sound precisely because the queried prefixes are a closed set,
which the code states next to the filter.

**Proof after O1–O4, with WSL raised to 12 GB** (2026-09-22; same config, L1 device-bound):

| | First proof (po2 19) | After O1+O2 (po2 19) | After O1–O4 (po2 20) |
|---|---|---|---|
| Segments | 7 | 3 | **1** |
| Prove time | 968 s | 413 s | **156 s** |
| Verify time | 124 ms | 59 ms | **24 ms** |
| Composite seal | 1.86 MB | 0.78 MB | **281 KB** |
| Peak RSS | 4.7 GB | 4.7 GB | 9.4 GB |

**Week-2 gate passed: 2.6 minutes for a device-bound proof of a real config on a laptop CPU**, 6.2×
faster than the first proof. Prove time now tracks the segment count (2^po2 cycles each), so
further cycle cuts only pay off when they drop a config below a segment boundary.

### RQ1: proof cost vs. config size (`scripts/bench_rq1_rq5.sh`, 2026-09-22)

Real Stanford configs, L1 device-bound, policy `full`, po2 20, laptop CPU (Ryzen 7 250, WSL 12 GB):

| Config | Size | Lines | Segments | Padded cycles | Prove | Verify | Composite seal | Peak RSS |
|---|---|---|---|---|---|---|---|---|
| bbrb | 8 KB | 395 | 1 | 1.05M | 176 s | 26 ms | 281 KB | 9.4 GB |
| roza | 15 KB | 726 | 2 | 1.31M | 195 s | 38 ms | 537 KB | 9.4 GB |
| bbra | 22 KB | 1,038 | 2 | 1.57M | 293 s | 37 ms | 549 KB | 9.4 GB |
| soza | 32 KB | 1,089 | 2 | 2.10M | 324 s | 43 ms | 562 KB | 9.4 GB |
| yoza | 77 KB | 2,668 | 4 | 4.19M | 842 s | 157 ms | 1.12 MB | 9.4 GB |

Prove time is roughly linear in *padded* cycles (the last segment rounds up to a power of two),
about 190–200 s per million padded cycles on this CPU. Four of five real configs prove in under
5.5 minutes; the 77 KB config takes 14 minutes. Verification stays at tens of milliseconds, and peak
memory is flat because it is set by segment size, not config size.

**Cross-vendor (2026-09-23).** One device-bound proof of a real Internet2 Junos router, policy
`threshold:80:high` (a single disclosed bit):

| Config | Size | Lines | Segments | Cycles | Prove | Verify | Composite seal |
|---|---|---|---|---|---|---|---|
| `salt.conf` | 156 KB | 5,339 | 10 | 9.57M | 1,792 s | 192 ms | 2.77 MB |

**The cost model is vendor-independent: ~180 s per ~1M-cycle segment**, matching the IOS runs
(176 s for one segment). Per byte, Junos is *cheaper* (11.5 s/KB vs 21 s/KB for the 8 KB IOS
config), because the fixed costs — rule pack decode, ECDSA verification, journal commit, about
270K cycles — dominate small configurations. Composite seals grow with segment count (2.77 MB
here), which is the argument for succinct receipts (constant ~223 KB, as the fleet proofs show)
whenever a proof is archived rather than checked once.

### RQ5: the verifier rejects every modelled attack

Seven cases against the bbrb receipt; **7/7 behave as expected**:

| Threat | Case | Expected | Observed |
|---|---|---|---|
| – | honest receipt, all expectations correct | ACCEPT | ACCEPT |
| T1 | receipt bytes tampered | REJECT | REJECT |
| T2 | config swapped after the device signed it | REJECT | REJECT (no proof can be produced) |
| T3 | replay: nonce is not the one issued | REJECT | REJECT |
| T3 | stale: export older than the freshness window | REJECT | REJECT |
| T4 | device not in the verifier's inventory | REJECT | REJECT |
| T5 | weakened rule pack (VTY timeout 600 → 6000) | REJECT | REJECT |

T6 (parser/device semantic gaps) is out of scope and is the companion evasion paper. T7 and T8
(verifier learns contents / differencing) are the subject of RQ3.

### RQ3: what each disclosure policy leaks (`analysis/leakage.py`, 2026-09-23)

Three measures, all in bits: **Shannon leakage** `H(O)` (average information in the output),
**min-entropy leakage** (how much easier it gets to guess the whole verdict vector in one try,
Smith, FoSSaCS 2009), and **attack leakage**, the same one-guess measure for `X`, the set of
*exploitable* controls that FAIL: cleartext transport, HTTP management, default or read-write SNMP
community, and no management ACL. `X` is what an adversary reading a compliance report wants.

Under the `independent` prior (per-control marginals fitted to the 37 complete configs, so the
sample's accidental correlations do not carry; `H(V) = 10.6` bits):

| Policy | Outputs | Shannon leak | Hidden | Min-entropy leak | Attack leak | Guess `X` before → after |
|---|---|---|---|---|---|---|
| `full` (today's report) | 1,594,323 | **10.6** | 0.0 | 5.24 | **1.62** | 0.33 → **1.00** |
| `counts` | 105 | 4.30 | 6.33 | 2.71 | 0.62 | 0.33 → 0.50 |
| `threshold:80` | 2 | **0.00** | 10.6 | 0.00 | **0.00** | 0.33 → 0.33 |
| `threshold:100` | 2 | 0.00 | 10.6 | 0.00 | 0.00 | 0.33 → 0.33 |
| `non_regression` (pair) | 2 | 0.70 | – | – | – | – |

The headline: **full disclosure hands the reader the exploitable-failure set with certainty**
(guessing `X` goes from 33% to 100%), which is what sharing a compliance report does today. The
threshold policies disclose *nothing* about `X` while still answering the verifier's actual
question. Counts sit in between: useful for dashboards, and they still raise the attacker's
one-guess odds by half.

Reported for all three priors in `results/rq3_leakage.{md,json}`. Two subtleties worth a paragraph
in the paper:

* Under the `uniform` prior, `threshold` leaks 0 Shannon bits but **1 bit of min-entropy**: a
  one-bit output still doubles the best single guess at the exact verdict vector. Average-case and
  worst-case measures disagree, and confidentiality claims must say which they mean.
* Under the `empirical` prior every complete config fails the threshold, so the output is constant
  and leaks nothing. That is an artefact of a 37-config sample in which nothing is compliant, not a
  property of the policy; it is why the independent prior carries the argument.

### RQ4: fleet attestation (`scripts/bench_fleet.sh`, 2026-09-23)

One proof over a committed inventory, built by RISC Zero composition: the fleet guest calls
`env::verify` on each per-device receipt, then `fleet::run` recomputes the inventory Merkle root
from the device keys those proofs carry. Each device discloses a single threshold bit; the fleet
journal discloses one bit or a count.

| Devices | Segments in the device receipts | Aggregation cycles (user) | Prove | Verify | Fleet seal |
|---|---|---|---|---|---|
| 2 | 3 | 49,120 | 120 s | ~12 ms | 222,668 B |
| 3 | 5 | 63,346 | 177 s | 12.4 ms | 222,668 B |
| 5 | 11 | 91,594 | 575 s | 25.1 ms | 222,668 B |

**Fleet proof size is constant in fleet size** (identical to the byte across all three runs) and
verification stays in the tens of milliseconds. Only the prover's work grows.

**Correction to an earlier reading.** From the 2- and 3-device runs we inferred "about 57 s per
additional device". The 5-device run refutes that: cost tracks the **number of segments in the
device receipts being resolved**, not the device count, and it grows *faster* than linearly in our
data (+28 s per segment from 3→5 segments, +66 s per segment from 5→11). The 5-device fleet adds
the two largest configs, which alone carry 6 segments. The guest's own work is negligible
throughout (~14K cycles per extra device). Characterising the growth, and whether tree aggregation
flattens it, needs more points and is **TODO**; the paper must not state a per-device constant.

Verifier checks, all as expected:

| Case | Expected | Observed |
|---|---|---|
| Full fleet, correct inventory root and device count | ACCEPT | ACCEPT |
| Fleet proof that omits a device (T4) | REJECT | REJECT |
| Full fleet checked against the wrong rule pack | REJECT | REJECT |
| `AllSatisfied` policy over a non-compliant fleet | no proof exists | refused by the statement |

The journal for the 3-device fleet reads `devices 3, satisfied 0 of 3`: the verifier learns the
count and nothing about *which* device failed, or why. Unit tests additionally cover duplicate
keys, keys out of order, a stale export and a device audited against a different rule pack.

**Policy binding, verified end to end (2026-09-23).** After the fix below: a 2-device fleet proof
(159 s, verify 13.9 ms) carries `per-device policy threshold:80:high` in its journal; a verifier
pinning that policy accepts, and one demanding `threshold:0:` rejects. The same holds per device.
Both cases are now in `bench_fleet.sh` and `bench_rq1_rq5.sh` so every future run covers them.

Incidentally, the first attempt at this run was **refused by the freshness check**: the device
attestations were ~32 hours old against a 24-hour window (T3 doing its job on real inputs, not on a
synthetic test), and the run only proceeded with an explicit wider `--max-age`.

**Vulnerability found while writing the security argument (2026-09-23, fixed).** The fleet statement
required each member proof to disclose a `Threshold` bit but never checked *which* threshold. A
prover could have proved every device under `threshold:0` with an empty critical list — a policy no
configuration can fail — and produced a truthful-looking "all satisfied" fleet proof. The same gap
existed one level down: `verify` printed the per-device policy without comparing it to the one the
verifier required. Fixes: `FleetHeader`/`FleetJournal` now carry the required `device_policy` and
`fleet::run` rejects any member audited under a different one (regression test
`a_device_proved_under_a_weaker_policy_is_rejected`), and both verifiers accept `--expect-policy`.
Note that changing the guest changes its image ID, so receipts made before the fix no longer
verify — which is the intended behaviour, since the image ID is the audited program's identity.

**Method note.** The first run of this experiment was invalid and was discarded: two of the chosen
devices had never been enrolled, so `prove-fleet` failed on a missing file while the script
reported "refused, as expected". The script now verifies enrolment first and only calls a refusal
genuine when the fleet statement itself rejects the input. A harness that cannot tell "refused" from
"crashed" will manufacture a false security claim.

**Threats to validity.** 37 complete configs with only 12 distinct verdict vectors is a small
sample; the independent prior assumes controls fail independently, which real fleets violate
(templated devices fail together); and `EXPLOITABLE` encodes our judgement of what helps an
attacker. All three are stated in the paper, and the direction of the result does not depend on
them: any policy coarser than `full` strictly reduces attack leakage.

Both are pure refactors of *how* the statement is computed: after each one the full differential
test was re-run and stayed at 100% (2,827 configs, 34,034 verdicts, 209/209 error parity). The
bucketing had to reproduce the sre case-folding set (İ/ı → i, ſ → s) exactly, or it would have
silently skipped lines the reference matches.

End to end, L0, executor cycles for the 16 real configs: **0.68M–3.49M, down from 2.67M–17.99M
(3.9× to 5.2×)**. What's left at bbrb scale is dominated by constants (rule-pack JSON 0.20M,
ECDSA 0.21M), which are the next targets.

**Proof before/after O1+O2** (same config, L1 device-bound, po2 19, same laptop):

| | Before | After | Change |
|---|---|---|---|
| Total cycles | 3,407,872 | 1,179,648 | 2.9× fewer |
| Segments | 7 | 3 | |
| Prove time | 968 s | **413 s** | 2.3× |
| Verify time | 124 ms | **59 ms** | 2.1× |
| Composite seal | 1.86 MB | 0.78 MB | 2.4× smaller |
| Peak RSS | 4.7 GB | 4.7 GB | set by segment size, not total cycles |

Prove time falls less than cycles (2.3× vs 2.9×) because each segment has a fixed cost and
paging cycles barely moved (207K → 190K). The laptop still proves only about 2.9K cycles/s, so
the week-2 gate (< 5 min) is **still missed, by 1.4×**. What remains is mostly hardware (CPU-only
proving under a 7.5 GB WSL cap), not the statement.

### RQ5b: compliance-sensitive mutation testing (`analysis/mutation_test.py`, 2026-09-23)

Differential testing asks whether two implementations agree. It cannot tell us whether they agree
on inputs that *matter*: a corpus of production configurations exercises the verdicts those devices
happen to have, not the verdicts an attacker would try to manufacture. So for every real
production configuration and every control we apply a targeted edit derived from the control's own
meaning — a **weakening** when the control does not already FAIL, a **hardening** when it does not
already PASS — and record the transition, any collateral change to other controls, and above all
any **false PASS**: a weakened configuration still reported compliant. A cryptographically
certified false PASS is worse than no attestation at all.

| Platform | Configs | Mutants applied | Detected | Missed | False PASS | Mean collateral |
|---|---|---|---|---|---|---|
| Cisco IOS | 16 | 192 | 192 | 0 | 0 | 0.00 |
| Juniper Junos | 10 | 133 | 133 | 0 | 0 | 0.00 |

Every mutant moved the targeted control to the expected verdict and changed no other control.
Mutants and a manifest recording (config, rule, direction, before, after, collateral) are written
to `reference/mutants/<platform>/`.

**The mutation corpus through the differential harness (2026-09-24).** Oracles exported with
`export_reference.py --label mutant`, then `cargo run --example difftest`:

| Corpus | Configs | Verdicts | Fields | Agreement | Line diffs | Parse-error parity |
|---|---|---|---|---|---|---|
| IOS compliance-sensitive mutants | 192 | 2,496 | 3,072 | 100% | 0 | 0/0 |
| Junos compliance-sensitive mutants | 133 | 1,729 | 2,128 | 100% | 0 | 0/0 |

So the in-proof auditor matches the reference on precisely the inputs engineered to flip a control,
not only on the inputs the devices happened to be in. Running totals for RQ2 become **5,548 configs,
68,445 verdicts, 84,240 field observations, all agreeing**.

Coverage is not uniform, and the gaps are informative rather than hidden:

* On IOS, 10 of 13 controls are exercised. The three that are not — cleartext transport, idle
  timeout, management ACL — all depend on a `line vty` block, and no configuration in the Stanford
  corpus contains one. The auditor reports those controls `NEEDS_REVIEW` on every file, so there is
  no PASS to weaken; the mutation harness refuses to synthesise a VTY block, because inserting one
  changes several controls at once and would confound the collateral measure (see below).
* On Junos all 13 are exercised, because the Internet2 configurations are complete devices.

**Two harness errors this experiment exposed, both mine, both worth recording.** The first run
reported mean collateral 1.00 on IOS and 4.60 on Junos, and I did not report those numbers.

1. *Synthesising context.* The IOS harness created a `line vty` block when none existed, so a
   single "add `transport input telnet`" mutation silently created the management plane as well.
   Collateral fell to 0.00 once the edit was made conditional.
2. *Format switching.* Junos configurations exist in two formats and the parser chooses one for the
   whole file: a single `set` line appearing anywhere in a braces configuration reinterprets the
   entire document. Appending `set system services telnet` to a braces file is therefore not a
   targeted mutation — it discards the rest of the configuration. Junos mutations are now declared
   in both formats and applied structurally (insert inside the owning block, delete the block, or
   *replace* a leaf, since a device cannot hold both `protocol-version v1` and `v2`); collateral
   fell from 4.60 to 0.00 and 27 spurious "false PASS" results disappeared with it.

The second error is the more interesting one for the paper: it is a property of Junos syntax that a
mutation-based evaluation must respect, and it is exactly the kind of detail that makes
configuration text a harder input than the structured data every prior ZK-for-systems paper assumes.

### RQ3b: does the leakage result survive a correlated prior? (`analysis/leakage_priors.py`, 2026-09-23)

The RQ3 priors are modelling choices, and the empirical one rests on 37 configurations. Two
answers, both computed by **exact enumeration over all 3^13 = 1,594,323 verdict vectors** rather
than by the aggregate-state dynamic program of `leakage.py`.

*Cross-check.* On the three priors both implementations support (empirical, independent, uniform),
the enumeration reproduces every published figure exactly — Shannon, min-entropy, attack leakage
and the guessing probabilities. Two independent implementations agreeing to three decimals is the
only evidence we have that either is right.

**A correlated prior.** Real fleets are configured from templates, so verdicts cluster instead of
being independent — the objection the independent prior invites. We model it directly: choose one
of the 12 observed verdict vectors as a template, then flip each control independently with
probability ε. ε = 0 recovers the empirical prior and ε = 2/3 the uniform one.

| Prior | H(V) | full | counts | threshold:80 |
|---|---|---|---|---|
| template ε=0.02 | 5.60 | 5.60 | 4.00 | 0.000 |
| template ε=0.05 | 7.75 | 7.75 | 4.39 | 0.000 |
| template ε=0.10 | 10.56 | 10.56 | 4.70 | 0.000 |
| template ε=0.25 | 16.08 | 16.08 | 5.09 | 0.001 |
| independent | 10.64 | 10.64 | 4.30 | 0.000 |
| uniform | 20.61 | 20.61 | 5.39 | 0.001 |

(Shannon leakage in bits; min-entropy and attack-weighted leakage in
`results/rq3_leakage_priors.md`.) Attack leakage under the template family behaves as the
independent prior suggested: `counts` discloses 0.90 bits about the exploitable-failure set at
ε = 0.05 and 0.15 bits at ε = 0.25, while `threshold` discloses none. The ordering
full ≫ counts ≫ threshold is stable across every prior we can construct.

**A prior-independent bound.** The disclosure channel is *deterministic* — the output is a function
of the verdict vector — so for **any** prior the min-entropy leakage is at most log2 of the number
of outputs the policy can emit. This is not a measurement and does not depend on our corpus:

| Policy | Distinct outputs | Max min-entropy leakage, over all priors |
|---|---|---|
| full | 1,594,323 | 20.61 bits |
| counts | 105 | 6.71 bits |
| threshold | 2 | **1 bit** |

The threshold policy cannot leak more than one bit to any adversary under any prior, which is the
strongest form of the claim and the one the paper should lead with.

### RQ6b: fleet scaling to eight devices (`scripts/bench_fleet_scaling.sh`, 2026-09-24)

Eight Stanford devices enrolled, each proved under `threshold:80:high`, then aggregated in fleets of
2, 4 and 8 against the same inventory root.

| Devices | Member segments | Prove | s / segment | Verify | Fleet seal | Journal |
|---|---|---|---|---|---|---|
| 2 | 3  | 99.28 s  | 33.1 | 11.8 ms | 222,668 B | satisfied 0 of 2 |
| 4 | 7  | 247.44 s | 35.3 | 11.9 ms | 222,668 B | satisfied 0 of 4 |
| 8 | 15 | 451.22 s | 30.1 | 11.6 ms | 222,668 B | satisfied 0 of 8 |

**This corrects the earlier correction.** The 2/3/5-device run suggested aggregation cost grows
*faster* than linearly in member segments (52.3 s/segment at 11 segments against 35.4 at 5). With a
larger run the per-segment cost is 33.1, 35.3 and 30.1 s — flat, and the *largest* fleet is the
cheapest per segment. The honest statement is a band of roughly 30–40 s per member segment on this
laptop, with run A's 11-segment point outside it and thermal behaviour over a ten-minute proof as a
sufficient explanation. No per-device constant, and no growth model.

Seal size is 222,668 bytes in all six aggregation runs across both experiments, and verification is
11.6–12.4 ms except for run A's 5-device point (25.1 ms).

*Method note:* the per-device proofs in this run were made while analysis scripts were running on the
same laptop (member prove times 206–308 s against 152–203 s idle), so member wall-clock from this run
is not comparable with §RQ1. Segment counts, seal sizes and journals are unaffected, and the fleet
aggregation timings above are what the experiment measures.

### RQ7: rule-pack evolution (`analysis/rulepack_evolution.py`, `scripts/bench_rulepack_evolution.sh`, 2026-09-24)

R_t+1 applies the three edits a real benchmark revision makes: idle timeout 600 s → 300 s, password
minimum 8 → 12, and one added control (a remote syslog destination is required).

**Statement level.** Compiled-pack hash `9c29c664…` → `ed5d884a…`. Verdict churn: 16 of 208 verdicts
over the 16 production configs (all the added control); 812 of 10,543 over the 811-config test corpus,
of which 811 are the added control and exactly **one** is a tightened threshold flipping PASS → FAIL.

**Proof level** (bbrb, L1, `full` policy, po2 20):

| Check | Result | Required |
|---|---|---|
| R_t receipt, verifier pins H(R_t) | accepted | accepted |
| R_t receipt, verifier pins H(R_t+1) | refused | refused |
| R_t+1 receipt, verifier pins H(R_t+1) | accepted | accepted |
| R_t+1 receipt, verifier pins H(R_t) | refused | refused |

Re-proving: R_t 13 rules → 1 segment, 1,048,576 cycles, 141.21 s, verify 15.6 ms, seal 281,128 B;
R_t+1 14 rules → 1 segment, 1,048,576 cycles, 143.48 s, verify 15.0 ms, seal 281,128 B. Adding a
control is free within noise, because cost is dominated by parsing and the cycle count pads to the
same power of two.

**Finding: the field vocabulary is part of the trusted program.** A third pack (`…_v3.json`) adds a
control over `enable_password_present`, a field the Python reference evaluates but the guest's
baseline model does not carry. The guest **refuses** —
`EvalError("baseline has no field \"enable_password_present\"")` — so no proof exists rather than a
proof of something weaker. Supporting such a revision needs a new guest and therefore a new image id.
This was not designed for deliberately and is the most interesting thing the experiment produced.

**Finding: proof invalidation is total while semantic change is marginal.** A revision moving one
substantive verdict in ten thousand invalidates every outstanding proof. The paper proposes
per-control proofs aggregated like devices (verifier pins a set of control hashes) as the
construction that would fix it; not built.

*Two harness bugs worth recording.* (1) `NAME` is inherited from the Windows environment when WSL is
invoked from the host — it arrives as the machine name — so every `$NAME.*` path in the first version
of the script was wrong and all four checks reported "refused" for the wrong reason. Renamed to
`$DEV`/`$ZKAUDIT_DEV`. (2) The Python side hashes the canonical JSON while the host hashes the
*compiled* pack; both are legitimate identifiers but only the compiled hash is H(R) in the statement,
and the paper must quote that one.

### RQ9: device in the loop — auditor verdicts against device behaviour (`nos/probe.sh`, 2026-09-24)

The first evidence in this project that speaks to **C2** rather than C1. Every other fidelity result
compares our auditor with another auditor; this one compares it with a device.

**The device.** FRRouting 10.5.1 (the control plane in Cumulus Linux and SONiC), one daemon, run
unprivileged from a package extracted into `$HOME` with `-S -Z`, VTY on 127.0.0.1:2605. No
hypervisor, no licensed image, no root. Its CLI is IOS-like: `line vty`, `access-class`,
`exec-timeout`, `service password-encryption`. **It is not Cisco IOS**, and that bounds the result.

**Method.** For each state: boot the device, capture *the device's own* `show running-config`, probe
the behaviour, and — separately, without seeing the probe — run the auditor over the captured text.
`analysis/device_probe.py` joins them.

| Scenario | Control | Verdict | Probe | Observed | Outcome |
|---|---|---|---|---|---|
| idle_timeout_5s | CIS-IOS-1.2.9 | PASS | seconds to close an idle session | **4.5 s** | agree |
| idle_timeout_never | CIS-IOS-1.2.9 | FAIL | seconds to close an idle session | 20.0 (cap) | agree |
| mgmt_acl_on | 1.2-VTY-ACCESS-CLASS | FAIL | session from 127.0.0.1 (permitted) | admitted | harness check |
| mgmt_acl_on | 1.2-VTY-ACCESS-CLASS | FAIL | session from 127.0.0.2 (outside ACL) | **refused** | conservative |
| mgmt_acl_off | 1.2-VTY-ACCESS-CLASS | FAIL | session from 127.0.0.2, no ACL | admitted | agree |
| mgmt_acl_on | CIS-IOS-1.4.1-1.4.2 | FAIL | credentials in the device's config | plaintext-absent | conservative |
| credentials_plain | CIS-IOS-1.4.1-1.4.2 | FAIL | credentials in the device's config | plaintext-present | agree |
| banner_on | CIS-IOS-1.6-LOGIN-BANNER | PASS | notice before the login prompt | banner-shown | agree |
| banner_off | CIS-IOS-1.6-LOGIN-BANNER | FAIL | notice before the login prompt | no-banner | agree |
| banner_on | CIS-IOS-1.2.2 | NEEDS_REVIEW | session read off a raw TCP socket | **plaintext-readable** | conservative |
| banner_off | CIS-IOS-2.2.2-2.2.4 | FAIL | device log destination after a command | **grew** | conservative |
| banner_off | EXPORT-COMPLETENESS | n/a | log destination in the device's own export | **absent** | A5 finding |
| banner_off | CIS-IOS-1.5.2-1.5.3 | PASS | every socket the device listens on | tcp 127.0.0.1:2605 | agree |
| banner_off | CIS-IOS-2.1-HTTP-SERVER | NEEDS_REVIEW | every socket the device listens on | tcp 127.0.0.1:2605 | conservative |

**7 agree, 5 conservative, 1 A5 finding, 0 false assurance** over 8 of the 13 controls.

**The A5 finding is the one we did not expect.** With `log file <path>` set through the device's own
CLI, the device writes to that file (verified: the file grows after a command) while its
`show running-config` reports **no log destination at all**. A real NOS's export omits a
security-relevant setting. No config-based auditor -- ours or anyone's -- can see a behaviour the
export does not mention, and assumption A5 (the export is complete) is therefore not free. This was
found by probing, not by reasoning.

 The direction is what matters: every disagreement is
the auditor claiming *less* than the device deserves, never more. Theorem 1 says PASS may not be
emitted without evidence; on a real device the observed failure mode is exactly that.

The three conservative rows are all dialect mismatches, and they are worth naming because they
*measure* the C1→C2 gap rather than asserting it: FRR writes `access-class NAME` with no direction
where IOS writes `access-class 10 in`; it writes `enable password 8 <hash>` where IOS reserves
`enable secret` for the hashed credential; and it has no `ip http server` command at all, so the
control is unresolvable from the text even though the device runs no HTTP server.

One row deserves emphasis: `CIS-IOS-1.5.2-1.5.3` PASSes **by absence** — no SNMP community appears in
the configuration — and the probe confirms the device process holds exactly one listening socket, the
management VTY. A closed-world PASS checked against the device and found correct.

*In-proof auditor on the same captures:* `export_reference.py --label device` + `difftest` →
**5 configs, 65 verdicts, 80 field observations, 100% agreement, 0 line differences**. The program
inside the proof reads a real device's exported configuration the same way the reference does.

**What this does not establish.** Eight of 13 controls, one open-source NOS, one dialect. It is a
spot check, in the sense the word usually carries, and the correct claim is "the first evidence about
C2 in this work", not "C2 holds". The controls FRR cannot express at all (AAA, SSH version, NTP,
password policy) are untested by construction.

### RQ10: device attestation end to end, with the key in a TPM (`nos/attest_e2e.sh`, 2026-09-24)

This retires "device binding is simulated" as far as an emulator can. swtpm 0.10.1 (libtpms — the TPM
2.0 emulator QEMU uses) holds a P-256 signing key created **inside** the TPM with
`fixedtpm|fixedparent|sensitivedataorigin`, so the private key was generated on the TPM and has no
export path. Key persisted at handle `0x81010002`; public key
`04fa1cb5b9…ecc15d881a`.

Flow: the verifier issues a nonce → the on-box agent (`zk/scripts/device_agent.sh`, running on the
device) captures `show running-config` from the device's own CLI, hashes it, builds
`DEVICE_DOMAIN ‖ nonce ‖ timestamp ‖ SHA-256(config)` and signs it with `tpm2_sign` → the prover
produces a zkVM proof → the verifier checks it.

| Check | Result | Required |
|---|---|---|
| enrolled TPM key, own nonce, fresh, required policy | accepted | accepted |
| a different device key | refused | refused |
| a nonce the verifier did not issue | refused | refused |
| a one-second freshness window | refused | refused |
| a policy the verifier did not require | refused | refused |

Cost for the device's 307-byte configuration: 1 segment, 524,288 cycles, **prove 77.69 s, verify
23.0 ms, seal 267,880 B**. The in-proof ECDSA verification of the TPM's signature costs ~204K cycles,
the same as for a software key — the guest cannot tell where the key lived, which is the point: the
custody claim is A3's, not the proof's.

Two properties this demonstrates that the earlier runs did not: the signature is produced **outside**
our own Rust CLI, by a TPM, through `tpm2_sign` and a DER→`r‖s` conversion in the agent; and the
signed bytes are the device's own export rather than a file we chose.

**Caveats, stated plainly.** swtpm is a software TPM: it demonstrates the key-custody model and the
signing path, not physical tamper resistance. FRR is a real network OS stack but not a vendor image.
No claim is made about hardware TPMs in shipping routers.

### RQ13 (L3): what a schedule of attestations leaks (`analysis/leakage_sequence.py`, 2026-09-24)

Every other leakage number in this file concerns one proof. This closes the channel the paper itself
called its largest unmeasured one. Model: the verdict vector evolves between attestations, each
control changing independently with probability rho per period; V_1 from the template prior (eps=0.05);
400,000 sampled trajectories per curve; plug-in entropy with the Miller-Madow correction (residual
bias < 0.005 bits, reported because plug-in *under*-estimates, which is the dangerous direction).

Shannon leakage H(O^T), threshold at the population median (the informative regime):

| rho | T=1 | T=2 | T=6 | T=12 | bound |
|---|---|---|---|---|---|
| 0 (device never changes) | 0.966 | 0.966 | 0.966 | **0.966** | 12 |
| 0.01 | 0.967 | 1.123 | 1.737 | 2.619 | 12 |
| 0.05 | 0.967 | 1.418 | 3.082 | 5.362 | 12 |
| 0.10 | 0.966 | 1.581 | 3.794 | 6.833 | 12 |

**Three findings.**

1. **Repetition is not the enemy; change is.** A device that does not change leaks *exactly* as much
   after twelve attestations as after one (0.966 bits), because every later bit is determined by the
   first. Leakage tracks the device's churn rate, not the attestation count.
2. **The history says little about the present.** Across every run the one-guess probability of naming
   the device's *current* exploitable-failure set moves by at most 0.15 bits (0.149 -> 0.165 worst
   case). A schedule reveals that something moved and roughly when, not what is wrong today.
3. **Under the deployed policy it is nearly nothing.** With `threshold:80:high`, no template in our
   corpus passes (not one has all six high-severity controls passing), so the bit is constant and
   twelve attestations leak 0.006 bits. That is a property of this corpus, not a guarantee, which is
   why the headline table uses a threshold at the population median instead -- the regime a
   confidentiality claim actually has to survive.

The prior-independent bound still applies exactly: T binary outputs admit at most 2^T sequences, so a
schedule of T threshold attestations cannot leak more than T bits under any prior.

*Method note:* the first run used only `threshold:80:high` and produced 0.000-0.006 bits everywhere,
which looks like a strong privacy result and is really a statement about a uniformly non-compliant
corpus. Reporting only that would have been misleading; the median-threshold policy was added to
measure the regime where the channel carries information.

### RQ11: the native-execution floor (`zk/scripts/bench_native.sh`, 2026-09-24)

The TEE comparison in the paper asserted "five orders of magnitude" from a back-of-envelope estimate.
This measures it. `zkaudit native` runs `statement::run` -- the *same function* the guest proves --
on the same inputs, 100 repeats, and reports the mean. An enclave cannot go faster than this; it can
only add entry, exit and attestation overhead.

| Config | Size | Parse+eval (L0) | +ECDSA (L1) | Proved | Ratio |
|---|---|---|---|---|---|
| bbrb | 8 KB | 34.8 µs | 274.7 µs | 175.8 s | 640,044× |
| roza | 15 KB | 71.9 µs | 261.8 µs | 194.8 s | 744,041× |
| bbra | 21 KB | 82.7 µs | 267.3 µs | 293.4 s | 1,097,755× |
| soza | 31 KB | 101.9 µs | 296.0 µs | 324.2 s | 1,095,405× |
| yoza | 75 KB | 224.7 µs | 430.7 µs | 841.7 s | 1,954,144× |

**The estimate was wrong in our favour and we corrected it: the gap is six orders of magnitude, not
five.** The paper now says so explicitly, including that we had written the smaller number before
measuring.

**The cost shape inverts between the two settings.** Natively, the ECDSA check is ~200 µs regardless
of configuration size and dominates small inputs (87% of bbrb's time); parsing is tens of µs. In the
guest, ECDSA is ~204K cycles while parsing is ~395K for the same file. A zkVM gives hashing and
ECDSA accelerated precompiles and gives string handling no such help, so the thing that is nearly
free natively is the expensive half in a proof. That is the clearest statement we have of why
optimising a zkVM program is not optimising a program.

### RQ12: a second rule pack (`reference/make_stig_pack.py`, 2026-09-24)

The CIS packs could be the only thing the system is tuned to. This is a second profile in the style of
a DISA STIG for IOS management planes -- 14 controls, stricter where a DoD profile is stricter
(fifteen-character passwords instead of eight, SSH v2 as its own requirement, a management ACL at high
severity, a mandatory *remote* syslog destination rather than "remote or buffered"). No STIG clause
numbers are asserted; the pack is authored for this artifact and says so in its
`framework_version`.

Every rule reads a field the deployed guest already models, which is the point: **only H(R) changes,
and the same published program proves it** -- the RQ7 finding about vocabulary in reverse. Each rule is
validated through the auditor's own `ComplianceRule` model before it ships, so a rule the engine would
reject can never reach the guest.

The oracle exporter gained a `--pack FILE` option so any published pack can be evaluated, not just the
one the framework loader knows about; without it a second pack could never be tested against the
guest.

* Pack: 14 rules, canonical-JSON SHA-256 `dfe3b191...18e1`.
* Oracle over 827 IOS configurations (16 production, 21 complete fixtures, 790 fragments):
  11,578 verdicts, 0 parse errors.
* **Differential test against the guest: 827/827 configs, 11,578/11,578 verdicts, 12,405/12,405 field
  observations, 100% agreement, 0 line differences** -- with the *same* published guest, because every
  rule reads a field it already models.
* Cost: 496,097 guest cycles for the 8 KB configuration against 499,386 under the 13-rule CIS pack,
  and 3.109M vs 3.113M for the 77 KB one. A fourteenth control is **0.7% cheaper**, not more
  expensive: rule count is not the cost driver, parsing is.

*Bug found while doing this:* the exporter counted a file twice when `--corpus` and `--real` named the
same directory, which would have inflated every total in the fidelity table. Fixed with an
order-preserving de-duplication, and the totals in the paper were re-checked against it.

## 12. Target venues

Primary: **ACM CCS**, **USENIX Security**, **PETS** (several deadlines per year; privacy framing
fits C4). Secondary: NDSS, IEEE EuroS&P, ACSAC. Check current deadlines on the venue sites.
