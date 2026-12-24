//! The worked example: a vendor bank-account change that arrived by
//! email. The demo runs the exact documents shipped in `examples/`,
//! so what a reader sees in the folder is what the binary judges.

use crate::document::{parse_rule_document, parse_tool_call};
use crate::eval::{evaluate, Decision, Outcome};
use crate::json::{self, Error, Value};
use crate::time::parse_utc;

pub const RULE_JSON: &str = include_str!("../examples/rule.json");
pub const CORRECTION_JSON: &str = include_str!("../examples/correction.json");
pub const COUNTERFACTUAL_JSON: &str = include_str!("../examples/counterfactual.json");

pub struct DemoCase {
    pub name: String,
    pub expected: Decision,
    pub outcome: Outcome,
}

pub fn run_demo() -> Result<Vec<DemoCase>, Error> {
    let rule_doc = json::parse(RULE_JSON)?;
    let rules = parse_rule_document(&rule_doc)?;
    let counterfactual = json::parse(COUNTERFACTUAL_JSON)?;
    let cases = counterfactual
        .get("cases")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::new("demo_failed", "counterfactual document has no cases"))?;
    let mut results = Vec::new();
    for case in cases {
        let name = case
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("case")
            .to_string();
        let expected = match case.get("expected").and_then(Value::as_str) {
            Some("ALLOW") => Decision::Allow,
            Some("REQUIRE") => Decision::Require,
            Some("BLOCK") => Decision::Block,
            _ => {
                return Err(Error::new(
                    "demo_failed",
                    "counterfactual case has no valid expected decision",
                ))
            }
        };
        let call_doc = case
            .get("call")
            .ok_or_else(|| Error::new("demo_failed", "counterfactual case has no call"))?;
        let call = parse_tool_call(call_doc)?;
        // The demo judges at a fixed instant. A call document never
        // carries the time it is judged at: that would let a replayed
        // call choose a moment when its evidence was still fresh.
        let now = parse_utc("2026-12-24T12:00:00Z").expect("fixed demo time parses");
        let outcome = evaluate(&rules, &call, now);
        results.push(DemoCase {
            name,
            expected,
            outcome,
        });
    }
    Ok(results)
}

pub fn demo_value(cases: &[DemoCase]) -> Value {
    let items = cases
        .iter()
        .map(|case| {
            Value::Object(vec![
                ("name".to_string(), Value::String(case.name.clone())),
                (
                    "expected".to_string(),
                    Value::String(case.expected.as_str().to_string()),
                ),
                (
                    "decision".to_string(),
                    Value::String(case.outcome.decision.as_str().to_string()),
                ),
                (
                    "ok".to_string(),
                    Value::Bool(case.expected == case.outcome.decision),
                ),
                ("outcome".to_string(), case.outcome.to_value()),
            ])
        })
        .collect();
    Value::Object(vec![
        (
            "demo".to_string(),
            Value::String("vendor bank-account change arriving by email".to_string()),
        ),
        ("cases".to_string(), Value::Array(items)),
    ])
}

pub fn demo_text(cases: &[DemoCase]) -> String {
    let mut lines = vec![
        "Vendor bank-account change arriving by email".to_string(),
        "Rule: vendor-bank-change-verification (approved, expires 2027-06-30)".to_string(),
        String::new(),
    ];
    for case in cases {
        let mark = if case.expected == case.outcome.decision {
            "ok  "
        } else {
            "FAIL"
        };
        lines.push(format!(
            "[{mark}] {:<7} {}",
            case.outcome.decision.as_str(),
            case.name
        ));
        for reason in &case.outcome.reasons {
            if reason.paths.is_empty() {
                lines.push(format!("         {}: {}", reason.rule_id, reason.code));
            } else {
                lines.push(format!(
                    "         {}: {} ({})",
                    reason.rule_id,
                    reason.code,
                    reason.paths.join(", ")
                ));
            }
        }
    }
    lines.join("\n")
}
