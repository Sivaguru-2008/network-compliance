"""RQ7: what happens to existing proofs when the rule pack is revised?

Benchmarks are revised. CIS publishes new versions; an auditor tightens a
threshold; a new control is added after an incident. A compliance proof is bound
to `H(R)`, the hash of the exact rule pack it was evaluated against, so a
revision is not a background detail -- it decides whether yesterday's proof is
still evidence of anything.

This script measures the *statement-level* half of that question, natively:

* the two pack hashes, which a verifier pins;
* how many verdicts move between R_t and R_{t+1}, per rule and per configuration,
  over the real production corpus.

The *proof-level* half -- an old receipt being refused under the new hash, and
the cost of re-proving -- is measured by `zk/scripts/bench_rulepack_evolution.sh`,
which needs the zkVM.

R_{t+1} is synthetic but of a kind real revisions take: two tightened thresholds
and one added control. It is built by `reference/rulepack_cis_cisco_ios_v2.json`
and applied here to the loaded rule set so both halves evaluate the same rules.

Run from the repository root:
    python research/zk-compliance/analysis/rulepack_evolution.py
"""

import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
REFERENCE = HERE.parent / "reference"
RESULTS = HERE.parent / "results"
sys.path.insert(0, str(REPO_ROOT))

from auditor.engine.evaluator import ComplianceEngine  # noqa: E402
from auditor.models.rule import ComplianceRule  # noqa: E402
from auditor.pipeline import select_parser  # noqa: E402
from auditor.rules.loader import load_framework  # noqa: E402

PLATFORM = "cisco_ios"


def canonical(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def pack_of(ruleset) -> dict:
    return {
        "framework": ruleset.framework,
        "framework_version": ruleset.framework_version,
        "platform": PLATFORM,
        "rules": [
            {
                "id": rule.id,
                "severity": rule.severity.value,
                "condition": rule.condition.model_dump(mode="json", exclude_none=True),
            }
            for rule in ruleset.rules
        ],
    }


def revise(ruleset):
    """R_t -> R_{t+1}: tighten two thresholds, add one control."""
    revised = ruleset.model_copy(deep=True)
    notes = []
    for rule in revised.rules:
        condition = rule.condition
        if rule.id == "CIS-IOS-1.1-PASSWORD-MIN-LENGTH":
            assert condition.value == 8, condition
            condition.value = 12
            notes.append("tightened CIS-IOS-1.1-PASSWORD-MIN-LENGTH: >= 8 -> >= 12")
        if rule.id == "CIS-IOS-1.2.9":
            for clause in condition.all_of:
                if clause.operator.value == "less_or_equal":
                    assert clause.value == 600, clause
                    clause.value = 300
                    notes.append("tightened CIS-IOS-1.2.9: idle timeout <= 600 s -> <= 300 s")
    revised.rules.append(_rule_like(revised.rules[0], *ADDED_IN_VOCABULARY))
    notes.append(f"added {ADDED_IN_VOCABULARY[0]} ({ADDED_IN_VOCABULARY[3]['field']} "
                 f"{ADDED_IN_VOCABULARY[3]['operator']})")
    return revised, notes


#: A revision the deployed guest can evaluate: it reads a field already in the
#: baseline vocabulary, so only H(R) changes.
ADDED_IN_VOCABULARY = (
    "CIS-IOS-2.2.5-REMOTE-SYSLOG-REQUIRED",
    "A remote syslog destination is configured",
    "Local buffered logging is not sufficient; logs must leave the device.",
    {"field": "logging_hosts", "operator": "is_not_empty"},
)

#: A revision the deployed guest *cannot* evaluate: the field is not in the
#: baseline model the guest carries, so the guest refuses and no proof exists.
ADDED_OUT_OF_VOCABULARY = (
    "CIS-IOS-1.4.3-NO-REVERSIBLE-ENABLE",
    "No reversible enable password is configured",
    "A reversible 'enable password' must not be configured alongside the hashed secret.",
    {"field": "enable_password_present", "operator": "is_false"},
)


def _rule_like(template, rule_id, title, description, condition):
    return ComplianceRule(
        **{
            **template.model_dump(),
            "id": rule_id,
            "title": title,
            "description": description,
            "severity": "medium",
            "condition": condition,
            "baseline_fields": [condition["field"]],
        }
    )


def main() -> None:
    old = load_framework("CIS", PLATFORM, allow_cross_platform=True)
    new, notes = revise(old)

    old_pack, new_pack = pack_of(old), pack_of(new)
    old_hash = hashlib.sha256(canonical(old_pack)).hexdigest()
    new_hash = hashlib.sha256(canonical(new_pack)).hexdigest()

    # Keep the on-disk v2 pack byte-identical to what we just evaluated, so the
    # zkVM half of the experiment proves exactly these rules.
    (REFERENCE / "rulepack_cis_cisco_ios_v2.json").write_bytes(canonical(new_pack))

    # And a second revision that steps outside the guest's baseline vocabulary.
    # The deployed guest cannot evaluate it: supporting it needs a new guest, and
    # therefore a new program identity, not merely a new pack hash.
    out_of_vocab = new.model_copy(deep=True)
    out_of_vocab.rules.append(_rule_like(out_of_vocab.rules[0], *ADDED_OUT_OF_VOCABULARY))
    ov_pack = pack_of(out_of_vocab)
    (REFERENCE / "rulepack_cis_cisco_ios_v3.json").write_bytes(canonical(ov_pack))

    parser_cls, _ = select_parser("", vendor=PLATFORM)
    old_engine, new_engine = ComplianceEngine(old), ComplianceEngine(new)
    corpus = sorted(
        path
        for path in (REPO_ROOT / "dataset" / "real_world" / PLATFORM).iterdir()
        if path.is_file() and path.suffix != ".json"
    )

    # The production corpus alone would understate the effect: no Stanford
    # backbone configuration carries a `line vty` block or a password policy, so
    # both tightened thresholds sit on controls that are NEEDS_REVIEW there. The
    # test corpus contains configurations that do exercise them.
    test_corpus = sorted(
        path
        for path in (REPO_ROOT / "configs" / PLATFORM).iterdir()
        if path.is_file() and path.suffix != ".json"
    )

    churn = defaultdict(Counter)
    per_config = {}
    for path in corpus:
        baseline = parser_cls().parse(path.read_text(encoding="utf-8", errors="replace"), source_file=path.name)
        before = {r.rule_id: r.status.value for r in old_engine.evaluate(baseline)}
        after = {r.rule_id: r.status.value for r in new_engine.evaluate(baseline)}
        moved = 0
        for rule_id, verdict in after.items():
            was = before.get(rule_id, "-")
            if was != verdict:
                churn[rule_id][f"{was} -> {verdict}"] += 1
                moved += 1
        per_config[path.name] = moved

    # Second corpus, counted separately: the same revision over the test corpus.
    test_churn, test_moved, test_seen = defaultdict(Counter), 0, 0
    for path in test_corpus:
        try:
            baseline = parser_cls().parse(path.read_text(encoding="utf-8", errors="replace"), source_file=path.name)
        except Exception:
            continue
        before = {r.rule_id: r.status.value for r in old_engine.evaluate(baseline)}
        after = {r.rule_id: r.status.value for r in new_engine.evaluate(baseline)}
        test_seen += 1
        for rule_id, verdict in after.items():
            was = before.get(rule_id, "-")
            if was != verdict:
                test_churn[rule_id][f"{was} -> {verdict}"] += 1
                test_moved += 1

    report = {
        "platform": PLATFORM,
        "revision": notes,
        "rules_before": len(old.rules),
        "rules_after": len(new.rules),
        "rulepack_sha256_before": old_hash,
        "rulepack_sha256_after": new_hash,
        "out_of_vocabulary_revision": {
            "rule": ADDED_OUT_OF_VOCABULARY[0],
            "field": ADDED_OUT_OF_VOCABULARY[3]["field"],
            "canonical_json_sha256": hashlib.sha256(canonical(ov_pack)).hexdigest(),
            "note": "the reference auditor evaluates this field; the zkVM guest's baseline model "
                    "does not carry it, so the guest refuses and no proof exists",
        },
        "configs": len(corpus),
        "verdicts_before": len(corpus) * len(old.rules),
        "verdicts_changed": sum(per_config.values()),
        "churn_by_rule": {rule: dict(counts) for rule, counts in sorted(churn.items())},
        "changed_per_config": per_config,
        "test_corpus": {
            "configs": test_seen,
            "verdicts_before": test_seen * len(old.rules),
            "verdicts_changed": test_moved,
            "churn_by_rule": {rule: dict(counts) for rule, counts in sorted(test_churn.items())},
        },
    }
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "rq7_rulepack_evolution.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    print(f"R_t   {old_hash}  ({len(old.rules)} rules)")
    print(f"R_t+1 {new_hash}  ({len(new.rules)} rules)")
    for note in notes:
        print("  -", note)
    print(f"\n{report['verdicts_changed']} of {report['verdicts_before']} verdicts move across {len(corpus)} configs")
    for rule, counts in report["churn_by_rule"].items():
        print(f"  {rule:38s} {counts}")
    test = report["test_corpus"]
    print(f"\ntest corpus: {test['verdicts_changed']} of {test['verdicts_before']} verdicts move "
          f"across {test['configs']} configs")
    for rule, counts in test["churn_by_rule"].items():
        print(f"  {rule:38s} {counts}")


if __name__ == "__main__":
    main()
