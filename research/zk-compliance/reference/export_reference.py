"""Export the reference oracle for the zero-knowledge auditor.

The zkVM guest re-implements the Cisco IOS parser and the Kleene evaluator in
Rust. A proof is only worth something if that re-implementation says exactly
what the Python auditor says, so this script freezes the Python auditor's
answers as the ground truth for the differential test (RQ2 in
RESEARCH_DESIGN.md):

* ``rulepack_cis_cisco_ios.json``: the CIS rule pack in canonical form
  (sorted keys, no whitespace). Its SHA-256 is the ``H(R)`` public input.
* ``reference_cisco_ios.jsonl``: one line per corpus config, holding the
  observation of every field the rule pack reads and the verdict of every rule.

The IOS parser is forced rather than auto-detected: the guest only carries that
parser, so the comparison must be parser-to-parser. The auto-detected vendor is
recorded alongside so non-IOS files in the corpus can be filtered out later.

Every record carries a ``corpus_class``, because the corpora are not alike and
results must never mix them silently:

* ``real_production``: dataset/real_world (Stanford backbone, NSDI '12/'13).
* ``full_config``: detected as IOS, >= 50 lines, has a hostname and line blocks.
* ``fragment``: everything else -- grammar test snippets and ``show`` output.
  Useful for fidelity testing (RQ2), meaningless for cost or leakage (RQ1/RQ3).

Run from the repository root:  python research/zk-compliance/reference/export_reference.py
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from auditor.engine.evaluator import ComplianceEngine  # noqa: E402
from auditor.parsers.base import ParserError  # noqa: E402
from auditor.pipeline import select_parser  # noqa: E402
from auditor.models.rule import ComplianceRule, Platform, RuleSet  # noqa: E402
from auditor.rules.loader import load_framework  # noqa: E402

OUT_DIR = Path(__file__).resolve().parent


def canonical_json(payload) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def condition_fields(condition: dict) -> set:
    """Every baseline field a (nested) condition reads."""
    if "field" in condition:
        return {condition["field"]}
    children = condition.get("all_of") or condition.get("any_of") or []
    if "negate" in condition:
        children = [condition["negate"]]
    return set().union(*(condition_fields(child) for child in children)) if children else set()


def export_rulepack(ruleset, platform: str) -> tuple[list, str]:
    rules = [
        {
            "id": rule.id,
            "severity": rule.severity.value,
            "condition": rule.condition.model_dump(mode="json", exclude_none=True),
        }
        for rule in ruleset.rules
    ]
    pack = {
        "framework": ruleset.framework,
        "framework_version": ruleset.framework_version,
        "platform": platform,
        "rules": rules,
    }
    blob = canonical_json(pack)
    (OUT_DIR / f"rulepack_cis_{platform}.json").write_bytes(blob)
    return rules, hashlib.sha256(blob).hexdigest()


def ruleset_from_pack(path: Path):
    """Build an evaluable rule set from a published pack file.

    The oracle must be able to evaluate *any* pack a verifier might pin, not only
    the one the framework loader knows about, or a second rule pack could never
    be tested against the guest. Titles and remediations are stubs: the pack is
    the machine-readable part, and it is the only part the statement commits to.
    """
    pack = json.loads(Path(path).read_text(encoding="utf-8"))
    rules = pack["rules"]
    ruleset = RuleSet(
        schema_version="1.0",
        framework=pack["framework"],
        framework_version=pack["framework_version"],
        platform=Platform(vendor=pack["platform"].split("_")[0], os_family=pack["platform"]),
        rules=[
            ComplianceRule(
                id=rule["id"],
                title=rule["id"],
                description=f"{rule['id']} as published in {Path(path).name}.",
                severity=rule["severity"],
                condition=rule["condition"],
                baseline_fields=sorted(condition_fields(rule["condition"])),
                remediation={"summary": "See the published hardening guidance for this control."},
            )
            for rule in rules
        ],
    )
    return ruleset, rules, hashlib.sha256(canonical_json(pack)).hexdigest()


def observation_record(observation) -> dict:
    value = observation.value
    if isinstance(value, list):
        value = [item.model_dump(mode="json") if hasattr(item, "model_dump") else item for item in value]
    return {
        "detected": observation.detected,
        "unsupported": observation.is_unsupported,
        "value": value,
        "line_number": observation.line_number,
    }


def corpus_class(path: Path, text: str, autodetected: str | None, real_dirs: list, platform: str) -> str:
    if any(real in path.parents for real in real_dirs):
        return "real_production"
    if platform == "cisco_ios":
        looks_complete = "hostname" in text and ("line vty" in text or "line con" in text)
    else:  # juniper_junos: a complete candidate config names the host and its services
        looks_complete = "host-name" in text and "system" in text
    if autodetected == platform and text.count("\n") + 1 >= 50 and looks_complete:
        return "full_config"
    return "fragment"


def main() -> None:
    cli = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    cli.add_argument("--platform", default="cisco_ios", help="Parser and rule-pack platform key.")
    cli.add_argument("--corpus", type=Path, nargs="+", default=None)
    cli.add_argument(
        "--real",
        type=Path,
        nargs="*",
        default=None,
        help="Directories of verified real production configs.",
    )
    cli.add_argument("--limit", type=int, default=None, help="Only the first N files (for smoke tests).")
    cli.add_argument("--out", type=Path, default=None)
    cli.add_argument("--label", default=None, help="Force this corpus_class on every record (e.g. 'fuzz').")
    cli.add_argument("--pack", type=Path, default=None,
                     help="Evaluate a published pack file instead of the loaded CIS framework.")
    args = cli.parse_args()
    if args.corpus is None:
        args.corpus = [REPO_ROOT / "configs" / args.platform]
    if args.real is None:
        args.real = [REPO_ROOT / "dataset" / "real_world" / args.platform]
    real_dirs = [directory.resolve() for directory in args.real]

    if args.pack:
        ruleset, rules, pack_sha = ruleset_from_pack(args.pack)
    else:
        ruleset = load_framework("CIS", args.platform, allow_cross_platform=True)
        rules, pack_sha = export_rulepack(ruleset, args.platform)
    fields = sorted(set().union(*(condition_fields(rule["condition"]) for rule in rules)))
    engine = ComplianceEngine(ruleset)
    parser_cls, _ = select_parser("", vendor=args.platform)

    roots = [*args.corpus, *args.real]
    # dict.fromkeys de-duplicates while keeping order: --corpus and --real may
    # name the same directory, and a config counted twice would inflate every
    # total in the fidelity table.
    files = sorted(
        dict.fromkeys(
            path.resolve() for root in roots for path in root.rglob("*")
            if path.is_file() and path.suffix != ".json"
        )
    )[: args.limit]
    status_counts: dict = {}
    class_counts: dict = {}
    written = errors = 0
    out_path = args.out or OUT_DIR / f"reference_{args.platform}.jsonl"
    with out_path.open("w", encoding="utf-8") as sink:
        for path in files:
            raw = path.read_bytes()
            text = raw.decode("utf-8", errors="replace")
            record = {
                "file": path.relative_to(REPO_ROOT).as_posix(),
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
                "lines": text.count("\n") + 1,
            }
            try:
                detected_cls, confidence = select_parser(text)
                record["autodetected_vendor"] = detected_cls.name if hasattr(detected_cls, "name") else detected_cls.__name__
                record["autodetect_confidence"] = confidence
            except ParserError:
                record["autodetected_vendor"] = None
                record["autodetect_confidence"] = 0.0
            record["corpus_class"] = args.label or corpus_class(
                path, text, record["autodetected_vendor"], real_dirs, args.platform
            )
            class_counts[record["corpus_class"]] = class_counts.get(record["corpus_class"], 0) + 1
            try:
                baseline = parser_cls().parse(text, source_file=path.name)
            except Exception as exc:  # the reference must record parse failures, not skip them
                record["error"] = f"{type(exc).__name__}: {exc}"
                errors += 1
            else:
                record["observations"] = {name: observation_record(getattr(baseline, name)) for name in fields}
                verdicts = {result.rule_id: result.status.value for result in engine.evaluate(baseline)}
                record["verdicts"] = verdicts
                for status in verdicts.values():
                    status_counts[status] = status_counts.get(status, 0) + 1
            sink.write(json.dumps(record, sort_keys=True) + "\n")
            written += 1

    print(f"platform   : {args.platform}")
    print(f"rule pack  : {len(rules)} rules, sha256 {pack_sha}")
    print(f"fields read: {', '.join(fields)}")
    print(f"configs    : {written} written, {errors} parse errors, by class {class_counts}")
    print(f"verdicts   : {status_counts}")


if __name__ == "__main__":
    main()
