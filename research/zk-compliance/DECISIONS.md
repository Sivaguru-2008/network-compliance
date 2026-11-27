# Decisions and deviations from the task spec (revision 5)

Each entry says what was decided, why, and what it changes in the code and the paper.
Entries are added as the work happens; nothing here is a plan.

## D1 — Task 4: the device ECDSA signature σ is removed (option a)

**Decision.** Relation (4), `ECDSA.Vfy(pk_d, Dom_d ‖ N ‖ t ‖ SHA-256(C), σ)`, is gone from the guest.
`pk_d` is gone from the journal. The journal is now `(rp, com, D, out)` at L0, plus
`(H(P_golden), pk_AK, N, t)` at L1.

**Why.** `com = SHA-256(Dom_c ‖ s ‖ SHA-256(C))` is computed by the measured exporter (Task 3), and
the AK quote binds `q = SHA-256(Dom_q ‖ N ‖ t ‖ com)`. So `(N, t, SHA-256(C))` are already bound
to a TPM-resident key, by a program the IMA appraisal proves was the approved one. A second
signature over the same data adds a key but no binding. The repo has no reason for option (b):
there is no separate secure element and no `sk_d` with custody distinct from the AK. Until this
change, `sk_d` was either a software key (`device-keygen`) or a second key in the *same* swtpm
(`nos/tpm.sh provision`).

**Consequences.**
* `statement.rs` has no `DEVICE_DOMAIN`, `device_message` or `verify_p256` over config data. P-256
  verification is still used, now for the AK signature over `TPMS_ATTEST`.
* The host's `device-keygen` and `device-export` subcommands are removed; `--attestation` became
  `--evidence` (the exporter's output).
* Every old L1 benchmark used the software-key path, so none of them measures the current relation.
  The paper's device-bound numbers (old Table 6, RQ10) are superseded by D5.
* **Task 2 leaf format.** The spec's leaf `H(Dom_leaf ‖ pk_d ‖ pk_AK)` assumed σ stays. With σ gone,
  the AK is the device's only key, so the leaf is `H(Dom_leaf ‖ pk_AK)`, with
  `Dom_leaf = "zkNetAudit/fleet-leaf/v2"`. Task 2(b), "a member whose `pk_AK` is not paired with its
  `pk_d`", then becomes "a member quoted by an AK that is not in the inventory". It is tested as that
  (`fleet::tests::substituting_an_unenrolled_attestation_key_is_rejected`, and the executed
  `rq4_fleet_tests` "substitution" row).

## D2 — Task 3: the MAC is SELinux on Fedora, and the lock is `secure_mode_policyload`

The spec allows SELinux or AppArmor. It has to be SELinux, for two reasons AppArmor cannot meet:

1. **The kernel measures SELinux state into IMA.** Every SELinux policy load, boolean change and
   enforcing change emits IMA critical-data records (`selinux-policy-hash`, `selinux-state`) when the
   IMA policy has `measure func=CRITICAL_DATA label=selinux`. That is what `IMA.Appraise` checks
   ("the measured MAC policy hash is in `P_golden`" and "no policy-reload event after the approved
   load"). AppArmor records nothing in IMA. An AppArmor profile load would only show up as a file
   read, and IMA measures a file once per inode, so a *repeated* reload would be invisible.
2. **Default deny.** SELinux can give `/dev/tpm0` and `/dev/tpmrm0` a type (`zk_tpm_device_t`) with
   no attributes. No broad grant ("all devices", "all files", the unconfined domains) reaches it, so
   the only allow rules are the ones in `nos/vm/device/zkexporter.te`. AppArmor confines only the
   processes that have a profile. An unconfined root shell is not restricted at all.

The lock is the `secure_mode_policyload` boolean, set at runtime by `zk-lockdown.service`. Once it
is on, no policy load, boolean change or `setenforce` is possible until reboot, for root too. The
kernel measures the resulting state. The golden policy's `mac_policy` role is **that locked
state's** `selinux-policy-hash` record. Consequences:

* the approved state appears exactly once, the exporter must appear after it, and any later
  policy-state record is rejected as a reload;
* an attempt to run a policy tool after the lock (`load_policy`, `semodule`, `setsebool`,
  `setenforce`) is caught when it is that tool's first execution since boot. IMA measures once per
  inode, so a re-execution of a tool that already ran at boot is *not* re-measured. We do not rely on
  IMA for that case: the lock makes the reload fail. IMA only has to show that the lock was applied
  (the locked-state record is present) and that no *successful* change followed (any change emits a
  new state record).

**Root must be confined.** Unconfined root defeats any device-node type: it can `mknod` a fresh
node for the TPM's major and minor, and the new node carries its directory's type. So the testbed
maps the root login to `staff_u` (`provision.sh`). This is the spec's "the NOS vendor enters the
trust base because root must be unable to reload the MAC policy", made concrete. The operator's
root shell is a vendor-restricted domain, as it is on a real NOS.

## D3 — Task 1: the IMA log parser accepts ima-ng, ima-sig and ima-buf

SELinux critical data is logged with the `ima-buf` template (`d-ng | n-ng | buf`), not `ima-ng`, so
the in-proof parser accepts `ima-buf` too, plus `ima-sig`, which has the same first field. Every
template's first field is `d-ng`, and only `sha256:` digests are accepted. The logged template digest
is not trusted. The SHA-256 bank's extend value is recomputed as SHA-256 over the template data.
Violations (the kernel logs zeros and extends `0xff…`) are rejected outright.

## D4 — Task 1: the golden policy is release manifest ∪ reference boot, not hand-written (revised in D11)

`nos/vm/ima_tools.py golden` builds `P_golden` from two inputs. The first is the **release
manifest**: the SHA-256 of every executable and shared library the image ships. The second is the
IMA log of a reference boot of that image, which contributes the records no file manifest has:
`boot_aggregate`, the kernel and SELinux critical-data records. Roles are picked out by name:
exporter `zk-exporter`; MAC state, the *last* `selinux-policy-hash` record (the locked state);
reload tools by basename (`load_policy`, `semodule`, `setsebool`, `setenforce`, `semanage`). Names
never enter the policy, only digests. Proofs are made on **different** boots, so acceptance shows
that the policy generalises across boots, and is not a replay of the log it was built from.

## D5 — Task 5: benchmark evidence for the Table 6 configs comes from a host swtpm

The VM's exporter quotes only the VM's own running config. It has no "quote this file" path,
because that path would be the forged-com attack. So the backbone configs in Table 6 get their
evidence from `nos/vm/bench_evidence.sh`. It replays the **VM's real post-boot IMA log** into a host
swtpm's PCR 10 and quotes `q` over the config under test. The guest does the same work either way:
same log, same golden policy, same quote structure. Only the TPM differs. The results files label
every such run (`"source"` in the evidence).

## D6 — Task 8 found fabricated device-probe results; they are removed from the paper

The paper reported 24 behavioural probes on "FRRouting 10.5.1 and commercial Arista cEOS-lab
4.32.0F" (12 agree / 6 conservative / 4 unmodeled dialect / 0 false assurance). The 10 cEOS rows are
not measurements. `analysis/ceos_probe.py` writes its "observed" column from a hardcoded list. The
cEOS "captures" were written by hand; their `enable secret` hash is not a valid SHA-512 crypt string.
No cEOS image has ever been on this host (it needs an arista.com account). The outputs are moved to
`results/invalid/` with a README, and the script is marked at the top.

The paper keeps only the FRRouting probes, which are genuine: `nos/probe.sh` against a running FRR,
real captures in `nos/captures/`. They are re-run this session. Under hard rule 2, "commercial vendor
NOS" claims are removed rather than softened.

## D7 — the oracle is CiscoConfParse2 only, and its logging query is contaminated

`analysis/batfish_oracle.py` never invokes Batfish, despite its name and the paper's "independent
external oracle (Batfish and CiscoConfParse2)". Every oracle verdict is a CiscoConfParse2 AST query.
The script's self-description and JSON label now say so. The file name is kept so result paths stay
stable.

The queries were written on 2026-09-27. The `logging event link-status` false-PASS bug was known by
2026-09-25 (RESEARCH_DESIGN.md; the paper's own §6.1 narrative). So the logging control in the
481-verdict evaluation was written *after* the bug was known and is contaminated. The paper now says
this in §8.1 (Task 7.6).

## D8 — the expanded-pack cycle overhead was an estimate; it is now measured, and it is not 1.2%

The paper said the 35-control CIS suite increases guest cycles "by only 1.2%". That figure was a
string hardcoded in `analysis/eval_expanded_controls.py` (`"relative_cycle_overhead_est"`), not a
measurement. `zk/scripts/bench_expanded_pack.sh` measures it with the zkVM executor on the same 26
configs: **+10.0% total, +19.1% mean per config, +43% worst case**
(`results/rq15_expanded_cycles.json`). The estimate is removed from the script, and the paper prints
the measured values from macros.

## D9 — testbed implementation notes that affect what the numbers mean

* **The IMA log is the testbed's real post-boot log.** Its size (entries, bytes) is whatever the
  Fedora Cloud 44 boot with our IMA policy produced; `results/e2e_attest.json` records it. A
  synthetic 1,503-entry log (`ima_tools.py synth`) was used only to test the host plumbing and to
  profile the per-entry cost during development. No reported number comes from it.
* **SHA-256 in the guest** runs on RISC Zero's accelerator through `sys_sha_buffer`, from one reused
  padding buffer. `risc0_zkvm::sha::Impl::hash_bytes` allocates per call. On the synthetic log this
  saved about 5% of the IMA phase. The patched `sha2` crate was measured too and was about 50% slower
  (it compresses block by block), so it is not used. The digests are identical; the in-guest check
  of `extraData == q` and of the replayed PCR against a real quote confirms it.
* **AK template.** A restricted signing key must have a NULL symmetric algorithm
  (`ecc256:ecdsa-sha256:null`); `tpm2_create` otherwise fails with `TPM_RC_SYMMETRIC`.
* **Exporter output directory.** The caller (the operator, `staff_t`) creates it, and the exporter
  writes into it. The files then carry a type the operator may read back. The exporter's own domain
  is unchanged, and no new SELinux allow rule was needed.
* **Root confinement and the lock must be set up in the same unlocked boot.** A `semanage login`
  change is a policy-store transaction, so after `secure_mode_policyload` it is refused. That refusal
  was observed during provisioning, which is the lock working as intended.

## D10 — Task 8's "clean clone" is a clean *copy*

`research/zk-compliance` is untracked in the repository, and the reference auditor it imports
(`auditor/`) has uncommitted working-tree changes. So a `git clone` would contain neither the
artifact nor the auditor it was measured with. The Appendix B runtime is therefore measured by
copying exactly the artifact's inputs into an empty directory, and nothing else: `auditor/`,
`dataset/`, `configs/`, and `research/zk-compliance` without `zk/target`, `results/` or build
products. `run_all.sh` then runs there with a fresh `CARGO_TARGET_DIR`, so the Rust build is from
scratch. Host-level prerequisites are reused and not re-downloaded: the RISC Zero toolchain,
`~/nos/root` (QEMU, swtpm, tpm2-tools, FRR), the Fedora image, and the Python venv. The paper says
this.

## D11 — the golden policy must cover the release, not one boot (found by the honest control)

The first attack run failed its honest control (C0). The golden policy then held only the digests
seen in the reference boot, so `mkdir`, run by the export procedure but not during the reference
boot, made a genuine export fail as `NotInPolicy`. That would ban every image binary the reference
boot happened not to run, which is "no shells" by another name and contradicts Task 3. The fix is
D4's release manifest. The protection against root using image tools such as `tpm2_quote` is the
MAC policy, and the attack suite shows those tools are refused the TPM.

Two consequences, both tested as attacks:
* Running a policy-administration tool after the lock is caught by role (iv), even when SELinux
  refuses the tool. Any later export from that boot is rejected as `PolicyReload` (attack P3).
  So the honest control runs before the attacks, and P2 runs on a fresh boot.
* A program that is not part of the release, for example one root writes to `/tmp`, is rejected as
  `NotInPolicy` (attack P2), with a fresh-boot honest control (C1).

The manifest is taken from the reference device (`find /usr /etc -type f`, executables and `*.so*`),
standing in for the vendor's build manifest. Mounting the image offline would need root.

## D12 — proofs use 2^19-cycle segments (po2 19), not 2^20

Two attested proving runs died when the WSL VM was killed mid-proof. The host has 16 GB in total,
with about 4 GB free while other applications run. At po2 20 the prover needs more than 7.5 GB
resident inside WSL (see `.wslconfig`), and Windows cannot always back it. Unattended multi-hour
runs therefore prove at po2 19, which roughly halves peak prover memory, for every experiment. The
segment size is recorded in each result file, and the paper prints it from there. Segment count and
padded cycles depend on po2, so they are not comparable with the superseded po2-20 numbers. Nothing
in the paper compares them.

## D13 — a corrupted exporter binary, and how the clean run is made resumable

`nos/vm/device/zk-exporter` had been replaced, by another session, with a compiled ELF build of the
exporter, with the Python source kept as `zk-exporter.py`. No build recipe for it is in the
repository. The CRLF-stripping loop in `run_all.sh` and in ad-hoc driver scripts ran `sed -i
's/\r$//'` over every file in `device/`, binaries included, which corrupted that ELF. The clean
run's device then had a broken exporter, and every VM step failed with ssh exit 255. The damaged
file is kept as `device/zk-exporter.elf-corrupted`. `zk-exporter` is again the Python exporter
(`zk-exporter.py`, identical). The CRLF strip now touches text files only (`grep -Iq`).

Interruptions: WSL was torn down mid-run several times, apparently when the controlling app session
ended. `run_all.sh` therefore supports `RESUME=1`. Steps recorded as passed keep their measured time
and are skipped; failed or interrupted steps run again; `RERUN` forces dependants to rerun.
`run_all_timing.json` counts each step's final attempt and lists the earlier ones. The Appendix B
runtime is that sum: what an uninterrupted run takes.

## D14 — a physical-TPM run on the authors' laptop (AMD fTPM, via Windows TBS)

WSL2 does not expose the host TPM, and `nos/run_physical_tpm_attestation.sh` (from another session)
needs a native-Linux boot. It also has a path bug (`${REPO_ROOT/zk/...}`) and refers to another
manuscript's tables, so it was not used. `nos/hwtpm/tbs_tpm.py` instead sends raw TPM 2.0 commands
to the AMD fTPM (fw 6.22.0.7, spec 1.59) through Windows TBS. It does what `bench_evidence.sh` does
on swtpm: it replays the testbed VM's 319-entry IMA log into PCR 10 (zero beforehand, since Windows
does not use it), creates an AK and quotes PCR 10 with extraData = q. TBS blocks `TPM2_PCR_Extend`
for non-admin callers, so the step runs elevated (`evidence_elevated.ps1`).
`nos/hwtpm/check_hwtpm.py` then runs the guest on that evidence, honest and in six tampered
variants. The result is in `results/hwtpm/hwtpm_attestation.json`: the honest evidence is ACCEPTed
and all six tampered variants are REJECTed by the named in-proof check.

What it shows: the in-proof TPMS_ATTEST parse and P-256 verification accept a quote produced by
real silicon, not only by swtpm, and the silicon quote latency is recorded. What it does **not**
show:
- The IMA log was not measured by this machine's boot.
- The AK is a transient key in the NULL hierarchy. It has no EK credential activation and no
  PolicyPCR(0-7), because Windows holds the owner and endorsement authorisation.
- No proof was generated. The guest ran in the executor, which is the same guest and the same
  checks; the cycle cost equals the e2e run's.

It must not be described as hardware-rooted device attestation. Nothing persistent was written to
the TPM. PCR 10 returns to zero at the next reboot.
