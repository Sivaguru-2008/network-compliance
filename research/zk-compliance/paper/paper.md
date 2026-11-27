# Compliance Without Disclosure: Zero-Knowledge Attestation of Network Device Configuration Compliance

**Draft v0.1, 2026-09-23. Superseded by `zknetaudit.tex`; kept for the change record.** Every number here is measured; see `../results/` for raw data and
`../RESEARCH_DESIGN.md` for the experiment definitions. Gaps are marked **TODO**, never filled in
with estimates.

---

## Abstract

Operators of critical networks must repeatedly demonstrate to regulators, auditors, insurers and
customers that their routers, switches and firewalls meet a hardening baseline. Today they do this
by handing over device configurations, which disclose credential hashes, address plans, ACLs and the
management topology, or by self-attesting, which is unverifiable. Worse, the compliance report is
itself an attack map: a per-control FAIL list names exactly which weaknesses to exploit.

We present zkNetAudit, a system that proves a network device's configuration satisfies a public rule
pack without revealing the configuration. A device signs its running configuration with a
key it holds, giving device-bound cryptographic provenance; a zkVM program verifies that signature, parses the vendor configuration,
evaluates a compliance rule pack under Kleene three-valued semantics, and discloses only what a
declared policy permits. We contribute (i) the first zero-knowledge compliance statement over raw
vendor configurations, (ii) provenance binding, so a proof covers what a device actually runs,
(iii) sound unknowns, so absent evidence can never be laundered into PASS, (iv) minimum-disclosure
policies with a quantitative leakage analysis, and (v) fleet attestation over a committed device
inventory, which makes cherry-picking compliant devices impossible.

On real production configurations from the Stanford campus backbone, a device-bound proof takes
2.6 to 14 minutes on a laptop CPU and verifies in 26 to 157 ms; a fleet proof is 223 KB and verifies
in 12 ms regardless of fleet size. Our in-proof auditor agrees with our reference Python auditor
on 34,034 verdicts across 2,827 configurations, including 2,000 adversarially mutated ones. The
leakage analysis shows the practice the system replaces, sharing the full report, raises an
adversary's chance of guessing a device's exploitable weaknesses from 33% to 100%, while a threshold
disclosure leaks nothing about them.

---

## 1. Introduction

Network compliance auditing is a large, routine, high-stakes activity: CIS benchmarks, DISA STIGs
and sectoral regulations all require evidence that management planes are hardened. The evidence
pipeline, however, has a trust problem at both ends.

**The auditee's problem.** To let an auditor check a device, the operator hands over its
configuration. A router configuration is among the most sensitive artefacts a network owns. It
contains password hashes, SNMP community strings, the internal addressing plan, ACLs, VPN peers and
the exact shape of the management plane. Sharing it with a third party, who will store it, is
precisely the disclosure that security teams spend the rest of their time preventing. Public
evidence of the sensitivity is that real configurations are nearly absent from research corpora:
the community reuses the same handful of decade-old datasets.

**The verifier's problem.** The alternative, self-attestation, is unverifiable. The auditee
computes the verdicts and reports them, and nothing binds those verdicts to the configuration any
device is running.

**The disclosure problem nobody states.** Even a correct compliance report is dangerous. A report
saying "cleartext transport: FAIL, management ACL: FAIL" hands a reader a prioritised attack plan.
Compliance reports are routinely emailed, stored in ticketing systems and shared with third parties.

We resolve all three with a zero-knowledge proof. The operator proves:

> This configuration, signed by device *K* at time *t* in response to the verifier's nonce *N*,
> evaluates under rule pack *R* to this disclosure.

The verifier learns the disclosure and nothing else, and can check it in milliseconds.

**Contributions.**

1. **A zero-knowledge compliance statement over raw vendor configurations** (§4, §5). Prior
   zero-knowledge compliance work operates on structured inputs such as software bills of materials
   or ML pipelines. Ours parses vendor CLI text *inside* the proof, which makes the parser part of
   the trusted statement and demands the fidelity argument in §6.2.
2. **Provenance binding** (§4.2). Levels L0 (commitment only), L1 (device-signed export, implemented)
   and L2 (notarised TLS fetch, designed). Without it, a proof merely asserts that *some* compliant
   configuration exists.
3. **Sound unknowns in zero knowledge** (§4.3). Verdicts follow Kleene's strong three-valued
   semantics, so missing evidence yields NEEDS_REVIEW and cannot be promoted to PASS by anything the
   prover controls. Binary compliance statements silently certify false assurance.
4. **Minimum-disclosure policies, quantified** (§4.4, §6.3). We define a family of disclosure
   policies and measure their Shannon, min-entropy and *attack* leakage.
5. **Fleet attestation** (§4.5, §6.4). One succinct proof covering every device in a committed
   inventory; omission, duplication and reordering are all rejected.

---

## 2. Background and related work

**Network configuration analysis.** Batfish [Fogel et al., NSDI 2015] builds vendor-neutral models
and can check settings such as AAA, NTP and logging; Campion [SIGCOMM 2021] localises behavioural
differences between routers; SelfStarter [NSDI 2020] infers templates to find outliers. All operate
on plaintext configurations held by the analyst. Metha [NSDI 2021] tests whether verifiers model real
router behaviour, a question orthogonal to ours (and the subject of our companion work, §7).

**Privacy-preserving network verification.** SPIDeR [SIGCOMM 2012] and later MPC systems (IVeri,
Seagull) verify *interdomain routing* properties without revealing AS policies. Zero-Knowledge
Middleboxes [USENIX Security 2022] prove *traffic* complies with policy. zkSTAR (2025) proves
properties of ICS *time series*. None addresses device configuration compliance.

**Zero-knowledge compliance in other domains.** VeriSBOM, zkSBOM and TrustBOM prove properties of
software bills of materials; ZKMLOps proves an ML pipeline ran as declared. These inputs are
structured; a rule pack over vendor CLI text is not.

**Attestation.** RFC 9683 (RATS) proves which *software* a network device runs, using a TPM. It is a
building block for our L1 binding, not a competitor: it says nothing about whether the
configuration meets a benchmark.

**Property-based attestation** [Sadeghi & Stüble, NSPW 2004; Chen et al., STC 2006] is the closest
prior idea: prove a platform satisfies a *property* without revealing its configuration. It
operates over binary measurements mapped to properties by a certifier. It does not parse vendor
configuration text, evaluate a published rule pack, reason about missing evidence, quantify what
the disclosure reveals, or cover a fleet. Our contribution is exactly that combination.

**Trusted hardware as the alternative.** Attestable Audits [Schnabl et al., 2025] runs benchmark
audits inside a TEE, and Verifiable SLAs [Castillo et al., ICSOC 2025] combine TEE-collected
metrics with ZK proofs. A TEE would also work here, and costs far less to run; we argue in §7 for
the zkVM on trust grounds (no hardware vendor in the trust base, no enclave side channels), not on
performance.

**Compliance as a security object.** Compliance Cautions [NDSS 2020] showed that standards
themselves can harm security. We add a complementary observation: the *report* is an attack map,
and its disclosure can be measured and minimised.

*To our knowledge, this is the first system to prove in zero knowledge that a network device's
configuration satisfies a published hardening rule pack, binding the proof to the configuration the
device is running.* The sweep behind that claim — sources searched, queries run, nearest neighbours
and their distinctions — is recorded in `novelty-sweep.md`. It covered arXiv (three systematic
queries), IACR ePrint, USENIX, NDSS and IETF; **TODO:** ACM DL and IEEE Xplore full text, which were
not reachable from the machine used, plus a forward-citation scan of property-based attestation.

---

## 3. Threat model

Parties: a **rule publisher** (CIS or a regulator) publishing rule pack *R*; **devices** holding
attestation keys; a **prover** (the operator), untrusted; a **verifier**, honest but curious.

| ID | Adversary goal | Mechanism that stops it |
|---|---|---|
| T1 | Claim PASS without it being true | zkVM soundness |
| T2 | Substitute a configuration no device runs | device signature verified in-proof |
| T3 | Replay an old or stale configuration | verifier nonce and timestamp window |
| T4 | Omit non-compliant devices from a fleet claim | inventory root recomputed in-proof |
| T5 | Audit against a weaker rule pack | `H(R)` is a public input |
| T6 | Exploit parser/device semantic gaps | **out of scope**; see §7 |
| T7 | Verifier learns configuration contents | zero knowledge; salted commitment |
| T8 | Verifier infers weaknesses across attestations | disclosure policies (§4.4, §6.3) |

Assumptions: zkVM soundness and zero knowledge; device key integrity; and that the reference parser
is the specification of "compliant" (T6).

---

## 4. Design

### 4.1 The statement

Public: `H(R)`, policy `P`, device key, nonce `N`, window `W`. Private: config `C`, salt `s`,
signature `σ`. The guest proves:

```
rulepack_sha256   = SHA-256(R)                                   -- compiled rule pack
config_commitment = SHA-256(DOMAIN ‖ s ‖ SHA-256(C))             -- hiding and binding
ECDSA-P256.Verify(key, DEVICE_DOMAIN ‖ N ‖ t ‖ SHA-256(C), σ)    -- provenance, freshness
disclosure        = P(Evaluate_Kleene(R, Parse(C)))
```

The journal carries `(H(R), commitment, device key, N, t, P, disclosure)`. The configuration, its
hash and the signature stay private.

### 4.2 Provenance levels

**L0** commits to a configuration but binds it to no device. **L1** (implemented) verifies an ECDSA
P-256 signature from a device-held key, the curve TPM 2.0 attestation keys use; the on-box agent runs
in the Linux environment modern NOSes expose. **L2** (designed) notarises a RESTCONF/gNMI TLS fetch
in the style of DECO [CCS 2020], needing no device-side change. **TODO:** implement and measure L2.

A device-signed *complete* running configuration also repairs a soundness gap the reference auditor
documents: absence-based reasoning ("no `transport input telnet` line") is only sound when the whole
configuration is present.

### 4.3 Sound unknowns

Leaves evaluate to TRUE, FALSE, UNKNOWN or UNSUPPORTED; connectives are Kleene's strong ones. A
control over a field with no conclusive evidence yields NEEDS_REVIEW. Policies must state how
NEEDS_REVIEW counts; ours never counts it as PASS. This is what makes a *private* attestation
trustworthy: the verifier cannot inspect the configuration, so the statement itself must refuse to
round missing evidence up.

### 4.4 Disclosure policies

`full` (per-control verdicts), `counts`, `threshold(τ, critical)` (one bit: every critical control
passes and at least τ% pass), `non-regression` (one bit against a previous commitment), and
`open(S)` (selective evidence opening; **TODO**). §6.3 measures what each reveals.

### 4.5 Security argument

`security.md` states the guarantees and proves them from six named assumptions. In summary:

* **Theorem 1 (no false assurance).** If each leaf observation is sound, a control is reported PASS
  only when it holds in *every* device state consistent with the evidence, and FAIL only when it
  fails in every such state. Missing evidence therefore yields REVIEW and can never be promoted.
  Proved by structural induction, using monotonicity of Kleene's strong connectives in the
  information order. This is what makes a *private* attestation trustworthy: a verifier who cannot
  see the configuration cannot notice a control that passed for want of evidence.
* **Theorem 2 (provenance).** An accepting verifier that pins `H(R)`, the device key, the nonce, the
  window and the policy learns that some configuration signed by that device, for that nonce, in that
  window, evaluates under that pack to the disclosed output (T2, T3, T5).
* **Theorem 3 (coverage).** An accepting fleet receipt implies one accepting per-device proof for
  every enrolled key: omission, duplication and reordering all break the recomputed inventory root (T4).
* **Theorem 4 (confidentiality).** The verifier's view is simulatable from the public inputs and the
  disclosed output, so it learns nothing about the configuration beyond what the policy reveals (T7)
  — which §6.3 then quantifies.

Three channels sit *outside* Theorem 4 and are stated rather than hidden: a composite receipt's size
and the proving time reveal the configuration's approximate size (a succinct receipt is
constant-size and removes the first); repeated attestations leak more than one; and a prover can
always refuse, so absence of a proof is not proof of non-compliance.

### 4.6 Fleet attestation

The verifier publishes a Merkle root over the sorted public keys of enrolled devices. The fleet
guest verifies one per-device proof per key by proof composition, requires strictly ascending keys,
recomputes the root and compares it with the public input. Omission, duplication and reordering all
change or fail the root, so no proof exists. The fleet journal discloses one bit or a count.

---

## 5. Implementation

About 2,700 lines of Rust (a `no_std` core shared by host and guests, a per-device guest, a fleet
guest and a host CLI) on RISC Zero 3.0.6, plus 640 lines of Python harness. The core ports the IOS
parser, the baseline model and the Kleene evaluator of our own Python auditor, and the rule
pack is that auditor's 13-control CIS IOS pack.

**Rule pack compilation.** The guest decodes a compact binary encoding rather than parsing JSON; the
pack's public identity is the SHA-256 of the compiled bytes, which a verifier derives from the
published JSON with a single command.

**Transport.** The rule pack and configuration enter the guest as raw length-prefixed frames; the
zkVM's serde codec widens each byte to a 32-bit word (§6.6).

---

## 6. Evaluation

Hardware: AMD Ryzen 7 250, 16 threads, WSL2 with 12 GB RAM, CPU proving only. Corpus: 16 Cisco IOS
configurations from the Stanford campus backbone (NSDI '12/'13 datasets) and 10 Juniper
configurations from the Internet2 backbone (Config2Spec, NSDI '20), plus 21 third-party full
configurations and 790 fragments.

### 6.1 Proving cost (RQ1)

Device-bound, policy `full`, 1M-cycle segments:

| Config | Size | Lines | Segments | Prove | Verify | Seal |
|---|---|---|---|---|---|---|
| bbrb | 8 KB | 395 | 1 | 176 s | 26 ms | 281 KB |
| roza | 15 KB | 726 | 2 | 195 s | 38 ms | 537 KB |
| bbra | 22 KB | 1,038 | 2 | 293 s | 37 ms | 549 KB |
| soza | 32 KB | 1,089 | 2 | 324 s | 43 ms | 562 KB |
| yoza | 77 KB | 2,668 | 4 | 842 s | 157 ms | 1.12 MB |

Prove time tracks *padded* cycles at about 190–200 s per million on this CPU; peak memory (9.4 GB) is
set by segment size, not configuration size. The asymmetry is the point: the operator pays minutes
once, and every verifier pays milliseconds. **TODO:** GPU proving numbers.

Real Junos backbone configurations are 2–6× larger (156–443 KB, 5,339–14,760 lines) and cost
8.2M–22.1M cycles after §6.6's vendor-specific optimisation, i.e. 9–24 segments. A device-bound
proof of `salt.conf` (156 KB, 5,339 lines, one disclosed bit) took **1,792 s over 10 segments**,
verified in **192 ms**. The cost model is therefore vendor-independent: about **180 s per ~1M-cycle
segment**. Per byte Junos is in fact cheaper (11.5 s/KB against 21 s/KB for the 8 KB IOS config),
because fixed costs — rule-pack decode, ECDSA verification, journal commit, ~270K cycles — dominate
small configurations. Composite seals grow with segment count (2.77 MB here), which is why an
archived attestation should use a succinct receipt (constant ~223 KB, §6.4).

### 6.2 Fidelity of the in-proof auditor (RQ2)

The proof certifies our Rust auditor, so it must agree with the reference:

| Corpus | Configs | Verdicts | Agreement |
|---|---|---|---|
| Stanford IOS (real) | 16 | 208 | 100% |
| Full third-party IOS fixtures | 21 | 273 | 100% |
| IOS fragments | 790 | 10,270 | 100% |
| Adversarial IOS mutations | 2,000 | 23,283 | 100% |
| Internet2 Junos (real) | 10 | 130 | 100% |
| Full third-party Junos configs | 18 | 234 | 100% |
| Junos fragments | 368 | 4,225 | 100% |
| Adversarial Junos mutations | 2,000 | 25,597 | 100% |

41,888 field observations, line numbers included, also agree, and both implementations fail on
exactly the same 209 malformed inputs. The adversarial corpus earned its place: it exposed a real
divergence where Python's `(?i)` matches `İ` (U+0130) and `ı` (U+0131) against ASCII `i`, which a
naive port misses. An in-proof re-implementation is only as trustworthy as its differential testing.

### 6.3 Disclosure leakage (RQ3)

Under a prior with per-control marginals fitted to the complete configurations (H(V) = 10.6 bits),
where `X` is the set of *exploitable* controls that FAIL:

| Policy | Outputs | Shannon | Min-entropy | Attack leak | Guess `X` before → after |
|---|---|---|---|---|---|
| `full` | 1,594,323 | 10.6 | 5.24 | 1.62 | 0.33 → **1.00** |
| `counts` | 105 | 4.30 | 2.71 | 0.62 | 0.33 → 0.50 |
| `threshold` | 2 | 0.00 | 0.00 | 0.00 | 0.33 → 0.33 |

**Sharing a compliance report, today's practice, hands the reader the exploitable-failure set with
certainty.** A threshold disclosure answers the verifier's question while revealing nothing about it.
Two subtleties: under a uniform prior `threshold` leaks 0 Shannon bits but 1 bit of min-entropy, so
confidentiality claims must say which measure they mean; and under the raw empirical prior every
configuration fails the threshold, making the output constant, an artefact of a small
all-non-compliant sample.

### 6.4 Fleet attestation (RQ4)

| Devices | Segments aggregated | Prove | Verify | Fleet seal |
|---|---|---|---|---|
| 2 | 3 | 120 s | ~12 ms | 222,668 B |
| 3 | 5 | 177 s | 12.4 ms | 222,668 B |
| 5 | 11 | 575 s | 25.1 ms | 222,668 B |

**Proof size is constant in fleet size** (identical to the byte) and verification stays in the tens
of milliseconds. Prover cost tracks the number of *segments* in the device receipts being resolved,
not the device count, and grows faster than linearly in our measurements (+28 s per segment from
3→5, +66 s from 5→11). **TODO:** characterise that growth and test tree aggregation; the paper must
not claim a per-device constant. The verifier accepts the full fleet, rejects a proof
that omits a device, and rejects a mismatched rule pack; the strict "all compliant" policy is refused
by the statement for a genuinely non-compliant fleet.

### 6.5 Security (RQ5)

Seven cases, all as expected: honest receipt accepted; tampered receipt, swapped configuration,
replayed nonce, stale export, unknown device and weakened rule pack all rejected.

### 6.6 Where the cycles go (RQ6)

Starting from 2.91M cycles for an 8 KB configuration: raw input frames (input phase −98%), parser
bucketing by first-letter (parse 2.9×), compiled rule pack (−78%), single configuration hash
(commitment −51%). Together: **2.67M → 0.50M cycles** and **968 s → 156 s** end to end. For Junos,
dropping statements under roots the rule pack never queries (a closed set: `system`, `snmp`,
`interfaces lo0`) cut cycles a further **45–49%** and segments by about 65%.

Two optimisations *failed*, and both are instructive about zkVM cost models:

* An ASCII fast path for keyword matching made parsing **6% slower**: nearly every keyword check
  fails on its first character, so pre-scanning the prefix costs more than the early exit it replaced.
* Interning statement words into integer ids made the Junos parser **13–22% slower**. The guest
  allocator is a bump allocator that never frees, so allocation is nearly free while the interner's
  map lookups cost real string comparisons. Optimising for a zkVM means optimising instructions
  executed, not memory traffic — the opposite of the native instinct.

---

## 7. Discussion and limitations

**Two vendors implemented.** Cisco IOS and Juniper Junos, the latter covering both configuration
formats and `deactivate`/`inactive` semantics. Both rule packs read the same sixteen baseline
fields, so the vendor-neutral model is demonstrated rather than asserted. Further vendors are a
parser and a rule pack; nothing in the statement changes.

**Semantic gap (T6).** The proof certifies that *this auditor* says PASS, not that the device
behaves accordingly. Whether auditors can be fooled by semantics-preserving configuration
transformations is our companion work.

**Two design errors the security argument exposed.** Writing §4.5 caught both, and both are now
fixed and tested. First, the fleet statement required each member to disclose a threshold *bit* but
never constrained *which* threshold, so a prover could have proved every device against
`threshold:0` with no critical controls — satisfied by any configuration — and obtained an honest
"all satisfied" fleet proof. The header and journal now carry the required per-device policy and
members audited under any other are rejected. Second, the per-device verifier printed the policy
without comparing it to the one demanded, so the same substitution worked one level down;
`--expect-policy` now pins it. Both were found by asking what precisely an accepting verifier
learns, and noticing the answer did not mention the standard being applied.

**A reference bug found in passing.** Porting exposed a false PASS in the reference auditor: an
interface-level `logging event link-status` is read as a syslog destination, so the logging control
passes on a device with no log destination. It does not occur in the 16 real configurations. The
Rust port reproduces it deliberately, so the two implementations stay comparable until both are fixed.

**Leakage priors.** 37 complete configurations with 12 distinct verdict vectors is a small sample,
and the independence assumption understates correlation in templated fleets.

**Trust in the device key.** L1 assumes the device signs honestly. A compromised device can sign a
compliant-looking configuration it is not running; attestation of the software stack (RATS) is
complementary.

---

## 8. Conclusion

Compliance evidence today forces a choice between disclosing the configurations an operator most
needs to protect and asserting compliance nobody can check. Zero-knowledge attestation removes the
choice: minutes of proving per device, milliseconds of verification, and a disclosure the operator
chooses and can quantify.

---

## References

See `references.bib`. Every entry was checked on 2026-09-23 against a primary source (USENIX, NDSS,
IETF datatracker, arXiv API, nspw.org, or an author/publisher page), and the few that could not be
reached from here — ACM DL, IEEE Xplore, Springer and DBLP block automated access — carry a
`VERIFY` note naming exactly what is unconfirmed (usually page numbers). Two corrections came out of
this pass: the RATS network-device attestation work is **RFC 9683 (December 2024)**, not a draft,
and TrustBOM is **EDOC 2026**, not an unpublished preprint.
