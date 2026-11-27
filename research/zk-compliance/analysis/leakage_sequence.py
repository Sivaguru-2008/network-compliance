"""RQ13 (L3): what a *schedule* of attestations leaks, not a single proof.

The paper's leakage taxonomy calls this its largest unmeasured channel. A device
is not attested once; it is attested monthly or quarterly, and the sequence of
disclosures says more than any one of them -- a threshold bit that flips reveals
that something changed, and roughly when.

Model. The verdict vector evolves: each control independently changes with
probability `rho` per period, and when it changes it moves to one of the other
two verdicts uniformly. `rho = 0` is a frozen device; `rho = 0.05` is a device
where about one control in twenty moves per period. The initial vector is drawn
from the same priors as RQ3, including the correlated template family. The
adversary sees o_1..o_T, the policy output at each attestation.

Measures, all about the sequence rather than one output:

* **Shannon leakage** H(O^T). The channel is deterministic given the trajectory,
  so I(V^T; O^T) = H(O^T) exactly as in RQ3.
* **The prior-independent bound** log2 of the number of realisable sequences,
  which for a threshold policy is at most T bits however the device behaves.
* **Attack leakage** about X_T, the exploitable-failure set at the *final*
  attestation: what the whole history buys an adversary about the device's
  weaknesses today.

Estimation. Trajectories are sampled rather than enumerated (3^13 states over T
periods does not enumerate), so the entropies are plug-in estimates with the
Miller-Madow correction; the residual bias is at most (K-1)/(2N ln 2) bits and is
reported. Plug-in entropy *under*-estimates, which for a privacy claim is the
dangerous direction, so the correction and the bias bound are printed with the
result rather than left implicit.

Run from the repository root:
    python research/zk-compliance/analysis/leakage_sequence.py
"""

import json
import sys
from math import log2
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent / "results"
sys.path.insert(0, str(HERE))

from leakage import EXPLOITABLE, VERDICTS, load_rules, load_vectors  # noqa: E402

PASS, FAIL = 0, 1
SAMPLES = 400_000
PERIODS = 12
RNG = np.random.default_rng(20260924)


def draw_initial(templates, epsilon, controls, samples):
    """Template prior: inherit an observed vector, then flip each control."""
    chosen = templates[RNG.integers(0, len(templates), samples)]
    flip = RNG.random((samples, controls)) < epsilon
    shift = RNG.integers(1, 3, (samples, controls))  # 1 or 2: always a change
    return np.where(flip, (chosen + shift) % 3, chosen).astype(np.int8)


def step(state, rho):
    change = RNG.random(state.shape) < rho
    shift = RNG.integers(1, 3, state.shape)
    return np.where(change, (state + shift) % 3, state).astype(np.int8)


def threshold_bit(state, critical, minimum):
    """Threshold(minimum, critical). An empty critical list is a policy from the
    same family, and it is the one that makes the bit informative on this
    corpus: no template we hold passes all six high-severity controls, so with
    the critical clause the bit is constant and a schedule of them says nothing.
    The maximum-entropy case is the one a privacy claim has to survive."""
    passes = (state == PASS).sum(axis=1)
    ok = (passes * 100 >= minimum * state.shape[1])
    if len(critical):
        ok &= (state[:, critical] == PASS).all(axis=1)
    return ok.astype(np.int8)


def exploitable_set(state, exploitable_index):
    """Bitmask of exploitable controls that FAIL."""
    out = np.zeros(state.shape[0], dtype=np.int32)
    for bit, index in enumerate(exploitable_index):
        out |= ((state[:, index] == FAIL).astype(np.int32) << bit)
    return out


def entropy_bits(counts, samples):
    """Plug-in entropy with the Miller-Madow correction, in bits."""
    probabilities = counts[counts > 0] / samples
    plug_in = float(-(probabilities * np.log2(probabilities)).sum())
    support = int((counts > 0).sum())
    corrected = plug_in + (support - 1) / (2 * samples * np.log(2))
    return plug_in, corrected, support


def main() -> None:
    rules = load_rules()
    rule_ids = [rule_id for rule_id, _ in rules]
    controls = len(rules)
    critical = [i for i, (_, severity) in enumerate(rules) if severity == "high"]
    exploitable_index = [rule_ids.index(r) for r in sorted(EXPLOITABLE) if r in rule_ids]

    vectors = load_vectors(rule_ids)
    templates = np.array([[VERDICTS.index(v) for v in vector] for vector in sorted(set(vectors))],
                         dtype=np.int8)

    report = {
        "samples": SAMPLES,
        "periods": PERIODS,
        "controls": controls,
        "templates": len(templates),
        "policies": ["threshold:80:high (deployed)", "threshold:40: (no critical, near the population median)"],
        "model": "each control changes independently with probability rho per period",
        "runs": [],
    }

    policies = [("threshold:80:high", 80, critical), ("threshold:40:", 40, [])]
    for policy_name, minimum, critical_list in policies:
      for epsilon in (0.05,):
        for rho in (0.0, 0.01, 0.05, 0.10):
            state = draw_initial(templates, epsilon, controls, SAMPLES)
            prior_x = exploitable_set(state, exploitable_index)
            sequence = np.zeros(SAMPLES, dtype=np.int64)
            series = []
            for period in range(1, PERIODS + 1):
                if period > 1:
                    state = step(state, rho)
                bit = threshold_bit(state, critical_list, minimum)
                sequence = (sequence << 1) | bit
                # Shannon leakage of the whole history so far.
                counts = np.bincount(sequence)
                plug_in, corrected, support = entropy_bits(counts, SAMPLES)
                # One-guess leakage about the exploitable set at *this* period.
                current_x = exploitable_set(state, exploitable_index)
                x_counts = np.bincount(current_x)
                before = x_counts.max() / SAMPLES
                joint = sequence.astype(np.int64) * 32 + current_x
                joint_counts = np.bincount(joint)
                live = np.flatnonzero(joint_counts)
                after = 0.0
                for group in np.unique(live // 32):
                    members = live[live // 32 == group]
                    after += joint_counts[members].max() / SAMPLES
                series.append({
                    "period": period,
                    "shannon_bits": round(corrected, 4),
                    "shannon_plugin_bits": round(plug_in, 4),
                    "distinct_sequences": support,
                    "bound_bits": period,  # a binary output per period
                    "bias_bound_bits": round((support - 1) / (2 * SAMPLES * np.log(2)), 5),
                    "guess_X_before": round(float(before), 4),
                    "guess_X_after": round(float(after), 4),
                    "attack_leak_bits": round(log2(after / before), 4),
                })
            report["runs"].append({"policy": policy_name, "epsilon": epsilon, "rho": rho,
                                   "series": series})
            last = series[-1]
            print(f"{policy_name} rho={rho}: after {PERIODS} attestations "
                  f"H(O^T)={last['shannon_bits']:.3f} bits (bound {PERIODS}), "
                  f"{last['distinct_sequences']} distinct histories, "
                  f"guess X {last['guess_X_before']:.3f} -> {last['guess_X_after']:.3f}")

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "rq13_sequence_leakage.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    tsv = RESULTS / "rq13_sequence_leakage.tsv"
    with tsv.open("w", encoding="utf-8", newline="") as sink:
        sink.write("rho\tperiod\tshannon_bits\tbound_bits\tdistinct_histories\tguess_X_before\t"
                   "guess_X_after\tattack_leak_bits\n")
        for run in report["runs"]:
            for row in run["series"]:
                sink.write(f"{run['rho']}\t{row['period']}\t{row['shannon_bits']}\t{row['bound_bits']}\t"
                           f"{row['distinct_sequences']}\t{row['guess_X_before']}\t{row['guess_X_after']}\t"
                           f"{row['attack_leak_bits']}\n")
    print(f"wrote {tsv}")


if __name__ == "__main__":
    main()
