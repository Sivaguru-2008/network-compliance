//! Rule packs and the Kleene three-valued evaluator: a port of
//! `auditor/engine/conditions.py` and the status mapping in `evaluator.py`.
//!
//! This is the part of the statement that makes the proof *sound* rather than
//! merely private: a leaf over a field with no conclusive evidence is UNKNOWN,
//! and the connectives are Kleene's strong ones, so missing evidence can never
//! be promoted to PASS by anything the prover controls.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::Baseline;
use crate::pytext;

/// A rule pack in the canonical form written by `reference/export_reference.py`.
#[derive(Clone, Debug, Deserialize)]
pub struct RulePack {
    pub framework: String,
    pub framework_version: String,
    pub platform: String,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    pub id: String,
    pub severity: String,
    pub condition: Condition,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum Condition {
    AllOf { all_of: Vec<Condition> },
    AnyOf { any_of: Vec<Condition> },
    /// `negate` is the Python model's field name; `not` is its JSON alias.
    Not {
        #[serde(alias = "not")]
        negate: Box<Condition>,
    },
    Leaf(Leaf),
}

#[derive(Clone, Debug, Deserialize)]
pub struct Leaf {
    pub field: String,
    pub operator: String,
    #[serde(default)]
    pub value: Value,
    #[serde(default)]
    pub select: Option<String>,
    #[serde(default)]
    pub ignore_case: bool,
}

/// Per-control verdict, as `auditor.models.result.Status` spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    #[serde(rename = "PASS")]
    Pass,
    #[serde(rename = "FAIL")]
    Fail,
    #[serde(rename = "NEEDS_REVIEW")]
    NeedsReview,
    #[serde(rename = "UNSUPPORTED")]
    Unsupported,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::NeedsReview => "NEEDS_REVIEW",
            Verdict::Unsupported => "UNSUPPORTED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ternary {
    True,
    False,
    Unknown,
    Unsupported,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalError(pub String);

/// Evaluate every rule, in pack order.
pub fn evaluate(pack: &RulePack, baseline: &Baseline) -> Result<Vec<Verdict>, EvalError> {
    pack.rules
        .iter()
        .map(|rule| {
            Ok(match condition(&rule.condition, baseline)? {
                Ternary::True => Verdict::Pass,
                Ternary::False => Verdict::Fail,
                Ternary::Unknown => Verdict::NeedsReview,
                Ternary::Unsupported => Verdict::Unsupported,
            })
        })
        .collect()
}

fn condition(node: &Condition, baseline: &Baseline) -> Result<Ternary, EvalError> {
    match node {
        Condition::Leaf(leaf) => self::leaf(leaf, baseline),
        // Every child is evaluated (no short-circuit), so a malformed operand
        // anywhere is an error exactly as it is in the reference.
        Condition::AllOf { all_of } => {
            let states = all_of.iter().map(|c| condition(c, baseline)).collect::<Result<Vec<_>, _>>()?;
            Ok(if states.contains(&Ternary::False) {
                Ternary::False
            } else if states.contains(&Ternary::Unknown) {
                Ternary::Unknown
            } else if states.contains(&Ternary::Unsupported) {
                Ternary::Unsupported
            } else {
                Ternary::True
            })
        }
        Condition::AnyOf { any_of } => {
            let states = any_of.iter().map(|c| condition(c, baseline)).collect::<Result<Vec<_>, _>>()?;
            Ok(if states.contains(&Ternary::True) {
                Ternary::True
            } else if states.iter().all(|s| *s == Ternary::False) {
                Ternary::False
            } else if states.contains(&Ternary::Unknown) {
                Ternary::Unknown
            } else if states.contains(&Ternary::Unsupported) {
                Ternary::Unsupported
            } else {
                Ternary::False
            })
        }
        Condition::Not { negate } => Ok(match condition(negate, baseline)? {
            Ternary::True => Ternary::False,
            Ternary::False => Ternary::True,
            other => other,
        }),
    }
}

fn leaf(leaf: &Leaf, baseline: &Baseline) -> Result<Ternary, EvalError> {
    let observation = baseline
        .get(leaf.field.as_str())
        .ok_or_else(|| EvalError(format!("baseline has no field {:?}", leaf.field)))?;
    if observation.unsupported() {
        return Ok(Ternary::Unsupported);
    }
    if !observation.detected() {
        return Ok(Ternary::Unknown);
    }
    let value = select(observation.value(), leaf.select.as_deref(), &leaf.field)?;
    let holds = apply_operator(&leaf.operator, &value, &leaf.value, leaf.ignore_case)?;
    Ok(if holds { Ternary::True } else { Ternary::False })
}

/// Pluck `attribute` from each item of a list value (e.g. community names).
fn select(value: &Value, attribute: Option<&str>, field: &str) -> Result<Value, EvalError> {
    let Some(attribute) = attribute else {
        return Ok(value.clone());
    };
    let items = match value {
        Value::Null => return Ok(Value::Array(Vec::new())),
        Value::Array(items) => items,
        _ => return Err(EvalError(format!("'select' on field {field:?} requires a list value"))),
    };
    items
        .iter()
        .map(|item| {
            item.get(attribute)
                .cloned()
                .ok_or_else(|| EvalError(format!("items of {field:?} have no attribute {attribute:?}")))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Value::Array)
}

/// `apply_operator`: pure and total over already-detected values.
pub fn apply_operator(operator: &str, actual: &Value, expected: &Value, ignore_case: bool) -> Result<bool, EvalError> {
    let no_operand = matches!(operator, "is_true" | "is_false" | "is_empty" | "is_not_empty");
    if !no_operand && expected.is_null() {
        return Err(EvalError(format!("operator {operator:?} requires a 'value' operand")));
    }
    let (actual, expected) = if ignore_case {
        (fold_case(actual), fold_case(expected))
    } else {
        (actual.clone(), expected.clone())
    };
    let (a, e) = (&actual, &expected);
    Ok(match operator {
        "equals" => py_eq(a, e),
        "not_equals" => !py_eq(a, e),
        "is_true" => truthy(a),
        "is_false" => !truthy(a),
        "greater_than" => number(a, operator)? > number(e, operator)?,
        "greater_or_equal" => number(a, operator)? >= number(e, operator)?,
        "less_than" => number(a, operator)? < number(e, operator)?,
        "less_or_equal" => number(a, operator)? <= number(e, operator)?,
        "in_set" => contains(sequence(e, operator)?, a),
        "not_in_set" => !contains(sequence(e, operator)?, a),
        "subset_of" => {
            let allowed = sequence(e, operator)?;
            sequence(a, operator)?.iter().all(|item| contains(allowed, item))
        }
        "contains_any" => intersects(sequence(a, operator)?, sequence(e, operator)?),
        "contains_none" => !intersects(sequence(a, operator)?, sequence(e, operator)?),
        "is_empty" => sequence(a, operator)?.is_empty(),
        "is_not_empty" => !sequence(a, operator)?.is_empty(),
        // A regex engine is deliberately kept out of the guest; no IOS rule uses one.
        "matches_regex" => return Err(EvalError("matches_regex is not supported in the guest".into())),
        other => return Err(EvalError(format!("unhandled operator {other:?}"))),
    })
}

fn fold_case(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(pytext::casefold(s)),
        Value::Array(items) => Value::Array(items.iter().map(fold_case).collect()),
        other => other.clone(),
    }
}

/// Python `bool(x)`.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().map_or(false, |x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// `_as_number`: bools are rejected even though Python considers them ints.
fn number(value: &Value, operator: &str) -> Result<f64, EvalError> {
    match value {
        Value::Number(n) => n.as_f64().ok_or_else(|| EvalError(format!("unrepresentable number for {operator:?}"))),
        _ => Err(EvalError(format!("operator {operator:?} requires a numeric value, got {value}"))),
    }
}

/// `_as_sequence`: None is the empty list; anything else must be a list.
fn sequence<'v>(value: &'v Value, operator: &str) -> Result<&'v [Value], EvalError> {
    match value {
        Value::Null => Ok(&[]),
        Value::Array(items) => Ok(items),
        _ => Err(EvalError(format!("operator {operator:?} requires a list value, got {value}"))),
    }
}

fn contains(haystack: &[Value], needle: &Value) -> bool {
    haystack.iter().any(|item| py_eq(item, needle))
}

fn intersects(left: &[Value], right: &[Value]) -> bool {
    left.iter().any(|item| contains(right, item))
}

/// Python `==` over JSON-shaped values (`True == 1`, `2 == 2.0`).
pub fn py_eq(a: &Value, b: &Value) -> bool {
    fn numeric(v: &Value) -> Option<f64> {
        match v {
            Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
            Value::Number(n) => n.as_f64(),
            _ => None,
        }
    }
    match (a, b) {
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(p, q)| py_eq(p, q)),
        (Value::Object(x), Value::Object(y)) => {
            x.len() == y.len() && x.iter().all(|(k, v)| y.get(k).map_or(false, |w| py_eq(v, w)))
        }
        _ => match (numeric(a), numeric(b)) {
            (Some(x), Some(y)) => x == y,
            _ => a == b,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Obs;
    use serde_json::json;

    fn baseline(entries: &[(&'static str, Obs)]) -> Baseline {
        entries.iter().cloned().collect()
    }

    fn pack(condition: Value) -> RulePack {
        serde_json::from_value(json!({
            "framework": "T", "framework_version": "1", "platform": "cisco_ios",
            "rules": [{"id": "R", "severity": "high", "condition": condition}]
        }))
        .unwrap()
    }

    #[test]
    fn missing_evidence_is_never_promoted_to_pass() {
        let b = baseline(&[("a", Obs::Unknown), ("b", Obs::Found { value: json!(true), line: Some(1) })]);
        let all = pack(json!({"all_of": [{"field": "a", "operator": "is_true"}, {"field": "b", "operator": "is_true"}]}));
        assert_eq!(evaluate(&all, &b).unwrap(), [Verdict::NeedsReview]);
        let any = pack(json!({"any_of": [{"field": "a", "operator": "is_true"}, {"field": "b", "operator": "is_false"}]}));
        assert_eq!(evaluate(&any, &b).unwrap(), [Verdict::NeedsReview]);
    }

    #[test]
    fn one_proven_violation_condemns_all_of() {
        let b = baseline(&[("a", Obs::Unknown), ("b", Obs::Absent { value: json!(false) })]);
        let all = pack(json!({"all_of": [{"field": "a", "operator": "is_true"}, {"field": "b", "operator": "is_true"}]}));
        assert_eq!(evaluate(&all, &b).unwrap(), [Verdict::Fail]);
    }

    #[test]
    fn select_with_ignore_case() {
        let communities = json!([{"name": "PUBLIC", "access": null}, {"name": "x", "access": "rw"}]);
        let b = baseline(&[("snmp", Obs::Found { value: communities, line: Some(3) })]);
        let names = pack(json!({"field": "snmp", "select": "name", "operator": "contains_none",
                                "value": ["public", "private"], "ignore_case": true}));
        assert_eq!(evaluate(&names, &b).unwrap(), [Verdict::Fail]);
        let access = pack(json!({"field": "snmp", "select": "access", "operator": "contains_none",
                                 "value": ["rw"], "ignore_case": true}));
        assert_eq!(evaluate(&access, &b).unwrap(), [Verdict::Fail]);
    }
}
