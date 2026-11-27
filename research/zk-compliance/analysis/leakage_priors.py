"""RQ3b: does the leakage conclusion survive a different prior?

`leakage.py` measures disclosure under three priors (empirical, independent,
uniform) using a dynamic program over aggregate states. A reviewer's first
objection to that is the obvious one: the priors are modelling choices, and the
empirical one rests on 37 configurations. Two answers, both computed here.

**1. A correlated prior.** Real fleets are configured from templates, so device
verdicts cluster instead of being independent. We model that directly: pick one
of the observed verdict vectors as a template (uniformly over the distinct
templates), then flip each control independently with probability epsilon to one
of the other two verdicts. epsilon = 0 is the empirical prior; epsilon = 2/3 is
the uniform prior; between them lies a family with genuine correlation, which is
the regime a real fleet occupies.

**2. A prior-independent bound.** The disclosure channel is deterministic -- the
output is a function of the verdict vector -- so for *any* prior the min-entropy
leakage is at most log2 of the number of distinct outputs the policy can emit
(Smith, FoSSaCS 2009; Braun et al., MFPS 2009, for the capacity argument). That
is a worst-case statement over all priors, not a measurement, and for the
threshold policy it is one bit by construction.

Everything here is computed by exact enumeration over all 3^13 verdict vectors
rather than by dynamic programming, which also lets us check the two
implementations against each other (`--check`).

Run from the repository root:
    python research/zk-compliance/analysis/leakage_priors.py
"""

import argparse
import json
from math import log2
from pathlib import Path

import numpy as np

from leakage import EXPLOITABLE, RESULTS, VERDICTS, empirical_prior, load_rules, load_vectors, marginals

PASS, FAIL, REVIEW = 0, 1, 2


def digits(controls: int) -> tuple:
    """Every verdict vector, as one int8 column per control."""
    index = np.arange(3**controls, dtype=np.int64)
    return tuple(((index // 3**position) % 3).astype(np.int8) for position in range(controls))


def product_prior(per_control: list, columns: tuple) -> np.ndarray:
    probability = np.ones(columns[0].size, dtype=np.float64)
    for column, distribution in zip(columns, per_control):
        table = np.array([distribution[verdict] for verdict in VERDICTS], dtype=np.float64)
        probability *= table[column]
    return probability


def empirical_array(prior: dict, rule_ids: list, columns: tuple) -> np.ndarray:
    probability = np.zeros(columns[0].size, dtype=np.float64)
    for vector, weight in prior.items():
        index = sum(VERDICTS.index(verdict) * 3**position for position, verdict in enumerate(vector))
        probability[index] += weight
    return probability


def template_prior(vectors: list, epsilon: float, columns: tuple) -> np.ndarray:
    """Mixture over observed templates with independent per-control noise."""
    templates = sorted(set(vectors))
    weight = 1.0 / len(templates)
    probability = np.zeros(columns[0].size, dtype=np.float64)
    for template in templates:
        per_control = [
            {verdict: (1 - epsilon if verdict == value else epsilon / 2) for verdict in VERDICTS}
            for value in template
        ]
        probability += weight * product_prior(per_control, columns)
    return probability


# -- channel outputs and the attacker's target -----------------------------


def statistics(columns: tuple, rules: list) -> tuple:
    passes = np.zeros(columns[0].size, dtype=np.int16)
    fails = np.zeros(columns[0].size, dtype=np.int16)
    critical_ok = np.ones(columns[0].size, dtype=bool)
    subset = np.zeros(columns[0].size, dtype=np.int32)
    exploitable_order = sorted(EXPLOITABLE)
    for column, (rule_id, severity) in zip(columns, rules):
        passes += (column == PASS).astype(np.int16)
        fails += (column == FAIL).astype(np.int16)
        if severity == "high":
            critical_ok &= column == PASS
        if rule_id in EXPLOITABLE:
            subset |= (column == FAIL).astype(np.int32) << exploitable_order.index(rule_id)
    return passes, fails, critical_ok, subset


def output_ids(policy: str, passes, fails, critical_ok, controls: int) -> np.ndarray:
    if policy == "counts":
        return passes.astype(np.int64) * (controls + 1) + fails
    if policy.startswith("threshold"):
        minimum = int(policy.split(":")[1])
        return (critical_ok & (passes.astype(np.int64) * 100 >= minimum * controls)).astype(np.int64)
    raise ValueError(policy)


def group_max(values: np.ndarray, group: np.ndarray) -> np.ndarray:
    """Largest value inside each group, for groups that are non-empty."""
    order = np.argsort(group, kind="stable")
    sorted_group, sorted_values = group[order], values[order]
    starts = np.concatenate(([0], np.flatnonzero(np.diff(sorted_group)) + 1))
    return np.maximum.reduceat(sorted_values, starts)


def measure(probability: np.ndarray, output: np.ndarray, subset: np.ndarray) -> dict:
    """Shannon, min-entropy and attack leakage for one deterministic channel."""
    live = probability > 0
    p, o, x = probability[live], output[live], subset[live]

    per_output = np.bincount(o, weights=p)
    per_output = per_output[per_output > 0]
    shannon = float(-np.sum(per_output * np.log2(per_output)))

    min_entropy = log2(float(group_max(p, o).sum()) / float(p.max()))

    joint = o.astype(np.int64) * 32 + x
    per_x = np.bincount(x, weights=p)
    joint_totals = np.bincount(joint, weights=p)
    live_joint = np.flatnonzero(joint_totals > 0)
    posterior = float(group_max(joint_totals[live_joint], live_joint // 32).sum())
    attack = log2(posterior / float(per_x.max()))

    return {
        "outputs": int(np.unique(o).size),
        "shannon_leakage_bits": round(shannon, 3),
        "min_entropy_leakage_bits": round(min_entropy, 3),
        "attack_leakage_bits": round(attack, 3),
        "attack_guess_before": round(float(per_x.max()), 4),
        "attack_guess_after": round(posterior, 4),
    }


def full_disclosure(probability: np.ndarray, subset: np.ndarray) -> dict:
    live = probability > 0
    p, x = probability[live], subset[live]
    per_x = np.bincount(x, weights=p)
    return {
        "outputs": int(live.sum()),
        "shannon_leakage_bits": round(float(-np.sum(p * np.log2(p))), 3),
        "min_entropy_leakage_bits": round(float(-log2(p.max())), 3),
        "attack_leakage_bits": round(float(-log2(per_x.max())), 3),
        "attack_guess_before": round(float(per_x.max()), 4),
        "attack_guess_after": 1.0,
    }


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cli.add_argument("--check", action="store_true", help="also print the three priors leakage.py reports")
    args = cli.parse_args()

    rules = load_rules()
    rule_ids = [rule_id for rule_id, _ in rules]
    controls = len(rules)
    vectors = load_vectors(rule_ids)

    columns = digits(controls)
    passes, fails, critical_ok, subset = statistics(columns, rules)

    priors = {
        "template_eps0.02": template_prior(vectors, 0.02, columns),
        "template_eps0.05": template_prior(vectors, 0.05, columns),
        "template_eps0.10": template_prior(vectors, 0.10, columns),
        "template_eps0.25": template_prior(vectors, 0.25, columns),
    }
    if args.check:
        priors["empirical"] = empirical_array(empirical_prior(vectors), rule_ids, columns)
        priors["independent"] = product_prior(marginals(vectors, controls), columns)
        priors["uniform"] = product_prior([{v: 1 / 3 for v in VERDICTS}] * controls, columns)

    policies = ["full", "counts", "threshold:100", "threshold:80"]
    report = {
        "controls": controls,
        "templates": len(set(vectors)),
        "method": "exact enumeration over all 3^13 = 1,594,323 verdict vectors",
        "priors": {},
        "worst_case_over_all_priors": {},
    }

    for policy in policies:
        if policy == "full":
            reachable = 3**controls
        else:
            reachable = int(np.unique(output_ids(policy, passes, fails, critical_ok, controls)).size)
        report["worst_case_over_all_priors"][policy] = {
            "distinct_outputs": reachable,
            "max_min_entropy_leakage_bits": round(log2(reachable), 3),
        }

    for name, probability in priors.items():
        probability = probability / probability.sum()
        live = probability > 0
        entry = {
            "H_V_bits": round(float(-np.sum(probability[live] * np.log2(probability[live]))), 3),
            "vectors_with_nonzero_probability": int(live.sum()),
            "policies": {},
        }
        for policy in policies:
            if policy == "full":
                entry["policies"][policy] = full_disclosure(probability, subset)
            else:
                output = output_ids(policy, passes, fails, critical_ok, controls)
                entry["policies"][policy] = measure(probability, output, subset)
        report["priors"][name] = entry

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "rq3_leakage_priors.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    text = render(report)
    (RESULTS / "rq3_leakage_priors.md").write_text(text, encoding="utf-8")
    print(text)


def render(report: dict) -> str:
    lines = [
        "# RQ3b: leakage under a correlated prior, and the prior-independent bound",
        "",
        f"{report['controls']} controls, {report['templates']} observed templates. {report['method']}.",
        "",
        "## Worst case over all priors (deterministic channel: log2 of the number of outputs)",
        "",
        "| policy | distinct outputs | max min-entropy leakage (bits) |",
        "|---|---|---|",
    ]
    for policy, entry in report["worst_case_over_all_priors"].items():
        lines.append(f"| {policy} | {entry['distinct_outputs']} | {entry['max_min_entropy_leakage_bits']} |")
    lines.append("")
    for prior, entry in report["priors"].items():
        lines += [f"## Prior: {prior} (H(V) = {entry['H_V_bits']} bits, "
                  f"{entry['vectors_with_nonzero_probability']} vectors with non-zero probability)", ""]
        lines.append("| policy | outputs | Shannon leak | min-entropy leak | attack leak | guess X before -> after |")
        lines.append("|---|---|---|---|---|---|")
        for policy, m in entry["policies"].items():
            lines.append(
                f"| {policy} | {m['outputs']} | {m['shannon_leakage_bits']} | "
                f"{m['min_entropy_leakage_bits']} | {m['attack_leakage_bits']} | "
                f"{m['attack_guess_before']} -> {m['attack_guess_after']} |"
            )
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    main()
