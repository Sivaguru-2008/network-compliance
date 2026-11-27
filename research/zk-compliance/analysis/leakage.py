"""RQ3: how much does each disclosure policy leak?

A compliance report is an attack map: "telnet enabled, no management ACL" tells
a reader exactly where to push. The proof hides the configuration, but whatever
the journal discloses is learned exactly. This script quantifies that, for each
policy in `statement::Policy`, under three priors over verdict vectors.

Three quantities per policy (all in bits):

* **Shannon leakage** `I(V;O) = H(O)`: the average information the output carries
  about the verdict vector `V`. `H(V) - H(O)` is what stays hidden.
* **Min-entropy leakage** `log2(V(V|O) / V(V))` (Smith, FoSSaCS 2009): how much
  easier it becomes to guess the *whole* verdict vector in one try. This is the
  standard worst-case measure for confidentiality.
* **Attack leakage**: the same one-guess measure, but for `X`, the set of
  *exploitable* controls that FAIL (cleartext transport, HTTP management, default
  or read-write SNMP, and no management ACL). Failing a banner check is not worth
  the same to an attacker as an open telnet port, and `X` is what an adversary
  reading a compliance report actually wants.

Priors, reported separately because they answer different questions:

1. `empirical`: the 37 complete configs we hold. Honest, but a small sample.
2. `independent`: each control drawn independently from its smoothed marginal in
   that sample. Removes the sample's accidental correlations.
3. `uniform`: every control uniform over {PASS, FAIL, NEEDS_REVIEW}: the
   maximum-uncertainty case, an upper bound on what disclosure can reveal.

Run from the repository root:  python research/zk-compliance/analysis/leakage.py
"""

import json
from collections import defaultdict
from math import log2
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
REFERENCE = HERE.parent / "reference"
RESULTS = HERE.parent / "results"

VERDICTS = ("PASS", "FAIL", "NEEDS_REVIEW")
COMPLETE_CLASSES = {"real_production", "full_config"}

#: Controls whose FAIL hands an attacker a way in, rather than a paperwork gap.
EXPLOITABLE = {
    "CIS-IOS-1.2.2",              # cleartext transport (telnet) on VTY
    "CIS-IOS-2.1-HTTP-SERVER",    # HTTP management plane
    "CIS-IOS-1.5.2-1.5.3",        # default SNMP community
    "CIS-IOS-1.5-SNMP-NO-WRITE",  # read-write SNMP community
    "CIS-IOS-1.2-VTY-ACCESS-CLASS",  # management reachable from anywhere
}


def load_rules() -> list:
    pack = json.loads((REFERENCE / "rulepack_cis_cisco_ios.json").read_text(encoding="utf-8"))
    return [(rule["id"], rule["severity"]) for rule in pack["rules"]]


def load_vectors(rule_ids: list) -> list:
    """Verdict vectors of the complete configs, in rule-pack order."""
    vectors = []
    for line in (REFERENCE / "reference_cisco_ios.jsonl").read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record.get("corpus_class") in COMPLETE_CLASSES and "verdicts" in record:
            vectors.append(tuple(record["verdicts"][rule_id] for rule_id in rule_ids))
    return vectors


# -- priors ----------------------------------------------------------------


def empirical_prior(vectors: list) -> dict:
    weight = 1.0 / len(vectors)
    prior = defaultdict(float)
    for vector in vectors:
        prior[vector] += weight
    return dict(prior)


def marginals(vectors: list, controls: int, alpha: float = 1.0) -> list:
    """Per-control distributions with Laplace smoothing."""
    out = []
    for index in range(controls):
        counts = {verdict: alpha for verdict in VERDICTS}
        for vector in vectors:
            counts[vector[index]] += 1.0
        total = sum(counts.values())
        out.append({verdict: count / total for verdict, count in counts.items()})
    return out


# -- state aggregation -----------------------------------------------------
#
# Every policy output and the attacker's target X are functions of three
# statistics of the verdict vector: how many controls PASS, how many FAIL, which
# exploitable controls FAIL, and whether every critical control PASSes. States
# aggregate vectors by that tuple, carrying both the total probability and the
# largest single-vector probability inside (needed for the one-guess measures).


def states_from_prior(prior: dict, rules: list) -> tuple:
    states = defaultdict(lambda: [0.0, 0.0])
    for vector, probability in prior.items():
        key = state_key(vector, rules)
        entry = states[key]
        entry[0] += probability
        entry[1] = max(entry[1], probability)
    h_v = -sum(p * log2(p) for p in prior.values() if p > 0)
    return dict(states), h_v, max(prior.values())


def states_from_marginals(per_control: list, rules: list) -> tuple:
    """Exact aggregation for a product prior, by dynamic programming."""
    states = {(0, 0, 0, True): [1.0, 1.0]}
    for index, (rule_id, severity) in enumerate(rules):
        nxt = defaultdict(lambda: [0.0, 0.0])
        bit = 1 << sorted(EXPLOITABLE).index(rule_id) if rule_id in EXPLOITABLE else 0
        for (passes, fails, subset, critical_ok), (total, best) in states.items():
            for verdict, probability in per_control[index].items():
                if probability == 0.0:
                    continue
                key = (
                    passes + (verdict == "PASS"),
                    fails + (verdict == "FAIL"),
                    subset | (bit if verdict == "FAIL" else 0),
                    critical_ok and (verdict == "PASS" or severity != "high"),
                )
                entry = nxt[key]
                entry[0] += total * probability
                entry[1] = max(entry[1], best * probability)
        states = {key: value for key, value in nxt.items()}
    h_v = sum(-sum(p * log2(p) for p in control.values() if p > 0) for control in per_control)
    max_vector = 1.0
    for control in per_control:
        max_vector *= max(control.values())
    return states, h_v, max_vector


def state_key(vector: tuple, rules: list) -> tuple:
    passes = sum(verdict == "PASS" for verdict in vector)
    fails = sum(verdict == "FAIL" for verdict in vector)
    subset = 0
    critical_ok = True
    exploitable_order = sorted(EXPLOITABLE)
    for (rule_id, severity), verdict in zip(rules, vector):
        if verdict == "FAIL" and rule_id in EXPLOITABLE:
            subset |= 1 << exploitable_order.index(rule_id)
        if severity == "high" and verdict != "PASS":
            critical_ok = False
    return passes, fails, subset, critical_ok


# -- policies --------------------------------------------------------------


def policy_outputs(states: dict, policy: str, controls: int) -> dict:
    """Group states by the output the policy would disclose."""
    grouped = defaultdict(lambda: defaultdict(lambda: [0.0, 0.0]))
    for (passes, fails, subset, critical_ok), (total, best) in states.items():
        if policy == "counts":
            output = (passes, fails, controls - passes - fails)
        elif policy.startswith("threshold"):
            minimum = int(policy.split(":")[1])
            output = critical_ok and passes * 100 >= minimum * controls
        else:
            raise ValueError(policy)
        entry = grouped[output][subset]
        entry[0] += total
        entry[1] = max(entry[1], best)
    return grouped


def measure(grouped: dict, h_v: float, max_vector: float) -> dict:
    """Shannon, min-entropy and attack leakage for one grouped policy output."""
    per_output = {output: sum(v[0] for v in by_subset.values()) for output, by_subset in grouped.items()}
    shannon = -sum(p * log2(p) for p in per_output.values() if p > 0)

    guess_given_output = sum(max(v[1] for v in by_subset.values()) for by_subset in grouped.values())
    min_entropy = log2(guess_given_output / max_vector)

    subset_totals = defaultdict(float)
    for by_subset in grouped.values():
        for subset, (total, _) in by_subset.items():
            subset_totals[subset] += total
    attack_prior = max(subset_totals.values())
    attack_posterior = sum(max(total for total, _ in by_subset.values()) for by_subset in grouped.values())

    return {
        "outputs": len(per_output),
        "shannon_leakage_bits": round(shannon, 3),
        "hidden_bits": round(h_v - shannon, 3),
        "min_entropy_leakage_bits": round(min_entropy, 3),
        "attack_leakage_bits": round(log2(attack_posterior / attack_prior), 3),
        "attack_guess_before": round(attack_prior, 4),
        "attack_guess_after": round(attack_posterior, 4),
    }


def full_disclosure(states: dict, h_v: float, max_vector: float, outputs: int) -> dict:
    """Every verdict disclosed: O = V, so the output determines everything."""
    subset_totals = defaultdict(float)
    for (_, _, subset, _), (total, _) in states.items():
        subset_totals[subset] += total
    return {
        "outputs": outputs,
        "shannon_leakage_bits": round(h_v, 3),
        "hidden_bits": 0.0,
        "min_entropy_leakage_bits": round(-log2(max_vector), 3),
        "attack_leakage_bits": round(-log2(max(subset_totals.values())), 3),
        "attack_guess_before": round(max(subset_totals.values()), 4),
        "attack_guess_after": 1.0,
    }


def non_regression_leakage(per_control: list) -> float:
    """`P_nonreg` over two independent attestations: one bit, mostly unused.

    A control regresses when it PASSed and then did not, so the disclosed bit is
    1 with probability prod_r (1 - a_r(1 - a_r)) for a_r = P(PASS).
    """
    probability = 1.0
    for control in per_control:
        a = control["PASS"]
        probability *= 1 - a * (1 - a)
    return -sum(p * log2(p) for p in (probability, 1 - probability) if p > 0)


def main() -> None:
    rules = load_rules()
    rule_ids = [rule_id for rule_id, _ in rules]
    controls = len(rules)
    vectors = load_vectors(rule_ids)

    def vector_count(per_control: list) -> int:
        """How many verdict vectors the prior gives non-zero probability."""
        total = 1
        for control in per_control:
            total *= sum(1 for p in control.values() if p > 0)
        return total

    empirical = empirical_prior(vectors)
    fitted = marginals(vectors, controls)
    uniform = [{verdict: 1 / 3 for verdict in VERDICTS} for _ in range(controls)]
    priors = {
        "empirical": states_from_prior(empirical, rules) + (None, len(empirical)),
        "independent": states_from_marginals(fitted, rules) + (fitted, vector_count(fitted)),
        "uniform": states_from_marginals(uniform, rules) + (uniform, vector_count(uniform)),
    }

    policies = ["full", "counts", "threshold:100", "threshold:80"]
    report = {
        "controls": controls,
        "configs_in_empirical_prior": len(vectors),
        "distinct_vectors_observed": len(set(vectors)),
        "exploitable_controls": sorted(EXPLOITABLE),
        "priors": {},
    }
    for name, (states, h_v, max_vector, per_control, vectors_supported) in priors.items():
        entry = {"H_V_bits": round(h_v, 3), "vectors_with_nonzero_probability": vectors_supported, "policies": {}}
        for policy in policies:
            if policy == "full":
                entry["policies"][policy] = full_disclosure(states, h_v, max_vector, vectors_supported)
            else:
                entry["policies"][policy] = measure(policy_outputs(states, policy, controls), h_v, max_vector)
        if per_control is not None:
            entry["policies"]["non_regression_pair"] = {
                "outputs": 2,
                "shannon_leakage_bits": round(non_regression_leakage(per_control), 3),
            }
        report["priors"][name] = entry

    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "rq3_leakage.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(render(report))
    (RESULTS / "rq3_leakage.md").write_text(render(report), encoding="utf-8")


def render(report: dict) -> str:
    lines = [
        "# RQ3: disclosure leakage",
        "",
        f"{report['controls']} controls; empirical prior from {report['configs_in_empirical_prior']} complete "
        f"configs ({report['distinct_vectors_observed']} distinct verdict vectors).",
        "",
    ]
    for prior, entry in report["priors"].items():
        lines += [f"## Prior: {prior} (H(V) = {entry['H_V_bits']} bits)", ""]
        lines.append("| policy | outputs | Shannon leak | hidden | min-entropy leak | attack leak | guess X before -> after |")
        lines.append("|---|---|---|---|---|---|---|")
        for policy, m in entry["policies"].items():
            if "min_entropy_leakage_bits" not in m:
                lines.append(f"| {policy} | {m['outputs']} | {m['shannon_leakage_bits']} | - | - | - | - |")
                continue
            lines.append(
                f"| {policy} | {m['outputs']} | {m['shannon_leakage_bits']} | {m['hidden_bits']} | "
                f"{m['min_entropy_leakage_bits']} | {m['attack_leakage_bits']} | "
                f"{m['attack_guess_before']} -> {m['attack_guess_after']} |"
            )
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    main()
