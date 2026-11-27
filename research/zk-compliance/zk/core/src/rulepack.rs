//! Compiled rule packs: the form the guest decodes (RQ6 optimisation O3).
//!
//! Parsing the ~3 KB JSON rule pack cost about 205K cycles in the guest, as much
//! as verifying the device's ECDSA signature. The compiled form is the same pack
//! encoded with postcard, a compact and deterministic serde format that decodes
//! without tokenising text.
//!
//! The SHA-256 of the compiled bytes is the pack's public identity (`H(R)` in the
//! journal). A verifier derives it from the published JSON with `zkaudit
//! rulepack-hash`. Compilation is deterministic, so the trust story is unchanged;
//! only the in-proof parse cost goes away.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

use crate::eval::{Condition, Leaf, Rule, RulePack};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RulePackError(pub String);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CompiledPack {
    framework: String,
    framework_version: String,
    platform: String,
    rules: Vec<CompiledRule>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct CompiledRule {
    id: String,
    severity: String,
    condition: CompiledCondition,
}

/// Externally tagged, unlike the JSON form, because postcard cannot decode
/// untagged enums (it is not self-describing).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum CompiledCondition {
    AllOf(Vec<CompiledCondition>),
    AnyOf(Vec<CompiledCondition>),
    Not(Box<CompiledCondition>),
    Leaf { field: String, operator: String, value: Operand, select: Option<String>, ignore_case: bool },
}

/// The operand values a rule may carry: JSON without objects.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
enum Operand {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<Operand>),
}

/// Encode a rule pack in its compiled form.
pub fn compile(pack: &RulePack) -> Result<Vec<u8>, RulePackError> {
    let compiled = CompiledPack {
        framework: pack.framework.clone(),
        framework_version: pack.framework_version.clone(),
        platform: pack.platform.clone(),
        rules: pack
            .rules
            .iter()
            .map(|rule| {
                Ok(CompiledRule { id: rule.id.clone(), severity: rule.severity.clone(), condition: compile_condition(&rule.condition)? })
            })
            .collect::<Result<_, RulePackError>>()?,
    };
    postcard::to_allocvec(&compiled).map_err(|e| RulePackError(format!("cannot encode rule pack: {e}")))
}

/// Decode a compiled rule pack back into the form the evaluator runs on.
pub fn decode(bytes: &[u8]) -> Result<RulePack, RulePackError> {
    let compiled: CompiledPack =
        postcard::from_bytes(bytes).map_err(|e| RulePackError(format!("not a compiled rule pack: {e}")))?;
    Ok(RulePack {
        framework: compiled.framework,
        framework_version: compiled.framework_version,
        platform: compiled.platform,
        rules: compiled
            .rules
            .into_iter()
            .map(|rule| Ok(Rule { id: rule.id, severity: rule.severity, condition: decode_condition(rule.condition)? }))
            .collect::<Result<_, RulePackError>>()?,
    })
}

fn compile_condition(condition: &Condition) -> Result<CompiledCondition, RulePackError> {
    let children = |nodes: &[Condition]| nodes.iter().map(compile_condition).collect::<Result<Vec<_>, _>>();
    Ok(match condition {
        Condition::AllOf { all_of } => CompiledCondition::AllOf(children(all_of)?),
        Condition::AnyOf { any_of } => CompiledCondition::AnyOf(children(any_of)?),
        Condition::Not { negate } => CompiledCondition::Not(Box::new(compile_condition(negate)?)),
        Condition::Leaf(leaf) => CompiledCondition::Leaf {
            field: leaf.field.clone(),
            operator: leaf.operator.clone(),
            value: operand(&leaf.value)?,
            select: leaf.select.clone(),
            ignore_case: leaf.ignore_case,
        },
    })
}

fn decode_condition(condition: CompiledCondition) -> Result<Condition, RulePackError> {
    let children = |nodes: Vec<CompiledCondition>| nodes.into_iter().map(decode_condition).collect::<Result<Vec<_>, _>>();
    Ok(match condition {
        CompiledCondition::AllOf(nodes) => Condition::AllOf { all_of: children(nodes)? },
        CompiledCondition::AnyOf(nodes) => Condition::AnyOf { any_of: children(nodes)? },
        CompiledCondition::Not(node) => Condition::Not { negate: Box::new(decode_condition(*node)?) },
        CompiledCondition::Leaf { field, operator, value, select, ignore_case } => {
            Condition::Leaf(Leaf { field, operator, value: value_of(value)?, select, ignore_case })
        }
    })
}

fn operand(value: &Value) -> Result<Operand, RulePackError> {
    Ok(match value {
        Value::Null => Operand::Null,
        Value::Bool(b) => Operand::Bool(*b),
        Value::Number(n) => match (n.as_i64(), n.as_f64()) {
            (Some(i), _) => Operand::Int(i),
            (None, Some(f)) if n.is_f64() => Operand::Float(f),
            _ => return Err(RulePackError(format!("rule operand {n} does not fit in an i64"))),
        },
        Value::String(s) => Operand::Str(s.clone()),
        Value::Array(items) => Operand::List(items.iter().map(operand).collect::<Result<_, _>>()?),
        Value::Object(_) => return Err(RulePackError("rule operands may not be objects".into())),
    })
}

fn value_of(operand: Operand) -> Result<Value, RulePackError> {
    Ok(match operand {
        Operand::Null => Value::Null,
        Operand::Bool(b) => Value::Bool(b),
        Operand::Int(i) => Value::from(i),
        Operand::Float(f) => {
            Value::Number(Number::from_f64(f).ok_or_else(|| RulePackError("non-finite float operand".into()))?)
        }
        Operand::Str(s) => Value::String(s),
        Operand::List(items) => Value::Array(items.into_iter().map(value_of).collect::<Result<_, _>>()?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::{evaluate, Verdict};
    use crate::model::{Baseline, Obs};
    use serde_json::json;

    #[test]
    fn compiled_pack_evaluates_like_the_json_pack() {
        let json_pack: RulePack = serde_json::from_value(json!({
            "framework": "CIS", "framework_version": "4", "platform": "cisco_ios",
            "rules": [
                {"id": "A", "severity": "high", "condition": {"all_of": [
                    {"field": "t", "operator": "is_false"},
                    {"field": "v", "operator": "subset_of", "value": ["ssh"]}]}},
                {"id": "B", "severity": "medium", "condition": {"any_of": [
                    {"field": "n", "operator": "greater_than", "value": 0},
                    {"not": {"field": "t", "operator": "is_true"}}]}},
                {"id": "C", "severity": "low", "condition": {"field": "s", "select": "name",
                    "operator": "contains_none", "value": ["public"], "ignore_case": true}}
            ]
        }))
        .unwrap();
        let bytes = compile(&json_pack).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(compile(&decoded).unwrap(), bytes, "compilation must be deterministic and round-trip");

        let baseline: Baseline = [
            ("t", Obs::Found { value: json!(false), line: Some(1) }),
            ("v", Obs::Found { value: json!(["ssh"]), line: Some(2) }),
            ("n", Obs::Unknown),
            ("s", Obs::Found { value: json!([{"name": "PUBLIC"}]), line: Some(3) }),
        ]
        .into_iter()
        .collect();
        assert_eq!(evaluate(&decoded, &baseline).unwrap(), evaluate(&json_pack, &baseline).unwrap());
        assert_eq!(evaluate(&decoded, &baseline).unwrap(), [Verdict::Pass, Verdict::Pass, Verdict::Fail]);
    }

    #[test]
    fn garbage_is_rejected() {
        assert!(decode(b"not a pack").is_err());
    }
}
