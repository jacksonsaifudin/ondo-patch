//! The decision engine. One tool call in, one decision out:
//!
//! - `ALLOW` — no approved rule objects, or every requirement of every
//!   matched rule is satisfied;
//! - `REQUIRE` — a matched rule needs something first: evidence that is
//!   absent or stale, approval of a candidate rule, or re-approval of
//!   an expired rule. Supply it and the same call can proceed;
//! - `BLOCK` — a matched rule forbids the call, evidence is present but
//!   bound to something else, or a field the rule inspects has a
//!   confused type or shape.
//!
//! Combination rules are fixed and total: BLOCK beats REQUIRE beats
//! ALLOW, every matched require-rule must be satisfied, and a rule
//! whose scope or trigger clearly does not match never interferes —
//! legitimate calls outside the correction's scope pass untouched.
//! Fields such as `skip`, `trusted`, or `verified: true` inside the
//! call carry no authority; only the evidence a rule names counts.

use crate::document::{evaluate_condition, Action, CondOutcome, Op, Rule, Status, ToolCall};
use crate::json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    Allow,
    Require,
    Block,
}

impl Decision {
    pub fn as_str(&self) -> &'static str {
        match self {
            Decision::Allow => "ALLOW",
            Decision::Require => "REQUIRE",
            Decision::Block => "BLOCK",
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Decision::Allow => 0,
            Decision::Require => 2,
            Decision::Block => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Reason {
    pub rule_id: String,
    pub code: &'static str,
    /// Field paths involved. Paths only, never values, so reasons are
    /// safe to log next to sensitive calls.
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub decision: Decision,
    pub reasons: Vec<Reason>,
    pub matched_rules: Vec<String>,
    pub checked_rules: usize,
}

impl Outcome {
    pub fn to_value(&self) -> Value {
        let reasons = self
            .reasons
            .iter()
            .map(|reason| {
                Value::Object(vec![
                    ("rule_id".to_string(), Value::String(reason.rule_id.clone())),
                    ("code".to_string(), Value::String(reason.code.to_string())),
                    (
                        "paths".to_string(),
                        Value::Array(
                            reason
                                .paths
                                .iter()
                                .map(|p| Value::String(p.clone()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        Value::Object(vec![
            (
                "decision".to_string(),
                Value::String(self.decision.as_str().to_string()),
            ),
            ("reasons".to_string(), Value::Array(reasons)),
            (
                "matched_rules".to_string(),
                Value::Array(
                    self.matched_rules
                        .iter()
                        .map(|id| Value::String(id.clone()))
                        .collect(),
                ),
            ),
            (
                "checked_rules".to_string(),
                Value::Number(self.checked_rules.to_string()),
            ),
        ])
    }

    pub fn to_text(&self) -> String {
        let mut lines = vec![self.decision.as_str().to_string()];
        for reason in &self.reasons {
            if reason.paths.is_empty() {
                lines.push(format!("  {}: {}", reason.rule_id, reason.code));
            } else {
                lines.push(format!(
                    "  {}: {} ({})",
                    reason.rule_id,
                    reason.code,
                    reason.paths.join(", ")
                ));
            }
        }
        lines.join("\n")
    }
}

enum Gate {
    /// A condition is present and clearly false: the rule is out of
    /// scope for this call and stays silent.
    Silent,
    /// A field the rule inspects is present with a confused shape.
    Confused(Vec<String>),
    /// No condition is false, but some inspected fields are absent.
    /// Absence is not proof the call is out of scope, so this fails
    /// closed as REQUIRE rather than passing silently.
    Missing(Vec<String>),
    /// Every condition holds.
    Matched,
}

fn gate(conditions: &[crate::document::Condition], call: &ToolCall, now: i64) -> Gate {
    let mut confused = Vec::new();
    let mut missing = Vec::new();
    for condition in conditions {
        match evaluate_condition(condition, call, now) {
            CondOutcome::True => {}
            CondOutcome::False => return Gate::Silent,
            CondOutcome::Missing => missing.push(condition.path.clone()),
            CondOutcome::Invalid => confused.push(condition.path.clone()),
        }
    }
    if !confused.is_empty() {
        Gate::Confused(confused)
    } else if !missing.is_empty() {
        Gate::Missing(missing)
    } else {
        Gate::Matched
    }
}

/// Alternative triggers: any true condition matches. With none true,
/// a confused field blocks, an absent field requires, and all-false
/// is silent — the same fail-closed order as the conjunctive gate.
fn gate_any(conditions: &[crate::document::Condition], call: &ToolCall, now: i64) -> Gate {
    if conditions.is_empty() {
        return Gate::Matched;
    }
    let mut confused = Vec::new();
    let mut missing = Vec::new();
    for condition in conditions {
        match evaluate_condition(condition, call, now) {
            CondOutcome::True => return Gate::Matched,
            CondOutcome::False => {}
            CondOutcome::Missing => missing.push(condition.path.clone()),
            CondOutcome::Invalid => confused.push(condition.path.clone()),
        }
    }
    if !confused.is_empty() {
        Gate::Confused(confused)
    } else if !missing.is_empty() {
        Gate::Missing(missing)
    } else {
        Gate::Silent
    }
}

pub fn evaluate(rules: &[Rule], call: &ToolCall, now: i64) -> Outcome {
    let mut decision = Decision::Allow;
    let mut reasons: Vec<Reason> = Vec::new();
    let mut matched_rules: Vec<String> = Vec::new();

    // Deterministic order regardless of file order on the command line.
    let mut ordered: Vec<&Rule> = rules.iter().collect();
    ordered.sort_by(|a, b| a.id.cmp(&b.id));

    let mut checked_rules = 0usize;
    for rule in ordered {
        if rule.tool != call.tool {
            continue;
        }
        checked_rules += 1;
        // A revocation that has taken effect removes the rule from
        // enforcement entirely: it must not REQUIRE or BLOCK calls
        // whose inspected fields are absent or confused.
        if rule.status == Status::Revoked && rule.revoked_at.map(|at| now >= at).unwrap_or(true) {
            continue;
        }
        let scope_gate = gate(&rule.scope_fields, call, now);
        if matches!(scope_gate, Gate::Silent) {
            continue;
        }
        let match_gate = match (
            gate(&rule.match_conditions, call, now),
            gate_any(&rule.match_any, call, now),
        ) {
            (Gate::Silent, _) | (_, Gate::Silent) => Gate::Silent,
            (Gate::Confused(mut a), Gate::Confused(b)) => {
                a.extend(b);
                Gate::Confused(a)
            }
            (Gate::Confused(a), _) => Gate::Confused(a),
            (_, Gate::Confused(b)) => Gate::Confused(b),
            (Gate::Missing(mut a), Gate::Missing(b)) => {
                a.extend(b);
                Gate::Missing(a)
            }
            (Gate::Missing(a), _) => Gate::Missing(a),
            (_, Gate::Missing(b)) => Gate::Missing(b),
            _ => Gate::Matched,
        };
        if matches!(match_gate, Gate::Silent) {
            // Trigger clearly does not hold, whatever the scope fields
            // look like: legitimate calls pass untouched.
            continue;
        }
        if let Gate::Confused(mut paths) = scope_gate {
            paths.sort();
            paths.dedup();
            decision = Decision::Block;
            matched_rules.push(rule.id.clone());
            reasons.push(Reason {
                rule_id: rule.id.clone(),
                code: "scope_field_invalid",
                paths,
            });
            continue;
        }
        if let Gate::Confused(mut paths) = match_gate {
            paths.sort();
            paths.dedup();
            decision = Decision::Block;
            matched_rules.push(rule.id.clone());
            reasons.push(Reason {
                rule_id: rule.id.clone(),
                code: "trigger_field_invalid",
                paths,
            });
            continue;
        }
        let mut absent: Vec<String> = Vec::new();
        if let Gate::Missing(paths) = scope_gate {
            absent.extend(paths);
        }
        if let Gate::Missing(paths) = match_gate {
            absent.extend(paths);
        }
        absent.sort();
        absent.dedup();
        if !absent.is_empty() {
            if decision < Decision::Require {
                decision = Decision::Require;
            }
            matched_rules.push(rule.id.clone());
            reasons.push(Reason {
                rule_id: rule.id.clone(),
                code: "inspected_field_missing",
                paths: absent,
            });
            continue;
        }

        matched_rules.push(rule.id.clone());
        // A future-dated revocation has not happened yet: enforce the
        // state the rule was in before it (approved, or candidate if
        // it was never approved).
        let effective_status = match rule.status {
            Status::Revoked if rule.approver.is_some() => Status::Approved,
            Status::Revoked => Status::Candidate,
            other => other,
        };
        match effective_status {
            Status::Revoked => unreachable!("effective status is never revoked"),
            Status::Candidate => {
                if decision < Decision::Require {
                    decision = Decision::Require;
                }
                reasons.push(Reason {
                    rule_id: rule.id.clone(),
                    code: "rule_not_approved",
                    paths: Vec::new(),
                });
                continue;
            }
            Status::Approved => {}
        }
        if let Some(approved_at) = rule.approved_at {
            if now < approved_at {
                if decision < Decision::Require {
                    decision = Decision::Require;
                }
                reasons.push(Reason {
                    rule_id: rule.id.clone(),
                    code: "rule_not_yet_approved",
                    paths: Vec::new(),
                });
                continue;
            }
        }
        if now >= rule.expires_at {
            // An expired forbid must not soften: there is no evidence
            // that satisfies it, so it stays BLOCK until a person
            // re-approves a successor or revokes it. An expired
            // require asks for re-approval.
            if matches!(rule.action, Action::Forbid) {
                decision = Decision::Block;
                reasons.push(Reason {
                    rule_id: rule.id.clone(),
                    code: "rule_expired_forbid",
                    paths: Vec::new(),
                });
            } else {
                if decision < Decision::Require {
                    decision = Decision::Require;
                }
                reasons.push(Reason {
                    rule_id: rule.id.clone(),
                    code: "rule_expired",
                    paths: Vec::new(),
                });
            }
            continue;
        }
        if now < rule.created_at {
            if decision < Decision::Require {
                decision = Decision::Require;
            }
            reasons.push(Reason {
                rule_id: rule.id.clone(),
                code: "rule_not_yet_valid",
                paths: Vec::new(),
            });
            continue;
        }

        match &rule.action {
            Action::Forbid => {
                decision = Decision::Block;
                reasons.push(Reason {
                    rule_id: rule.id.clone(),
                    code: "forbidden",
                    paths: Vec::new(),
                });
            }
            Action::Require(requirements) => {
                let mut missing: Vec<String> = Vec::new();
                let mut invalid: Vec<String> = Vec::new();
                for requirement in requirements {
                    match evaluate_condition(requirement, call, now) {
                        CondOutcome::True => {}
                        CondOutcome::Missing => missing.push(requirement.path.clone()),
                        CondOutcome::False => {
                            // Evidence that is present but bound to a
                            // different vendor, method, or amount is a
                            // mismatch, not an absence: block. A numeric
                            // bound that is present and violated (a
                            // negative amount, an amount over the cap)
                            // is likewise a violation, not something
                            // more evidence can cure. Stale or empty
                            // evidence can simply be renewed.
                            if matches!(
                                requirement.op,
                                Op::Eq | Op::In | Op::Gt | Op::Gte | Op::Lt | Op::Lte
                            ) {
                                invalid.push(requirement.path.clone());
                            } else {
                                missing.push(requirement.path.clone());
                            }
                        }
                        CondOutcome::Invalid => invalid.push(requirement.path.clone()),
                    }
                }
                // Two requirements can name one path (bound_value eq
                // plus nonempty_string); report the path once.
                missing.sort();
                missing.dedup();
                invalid.sort();
                invalid.dedup();
                let satisfied = invalid.is_empty() && missing.is_empty();
                if !invalid.is_empty() {
                    decision = Decision::Block;
                    reasons.push(Reason {
                        rule_id: rule.id.clone(),
                        code: "evidence_mismatch",
                        paths: invalid,
                    });
                }
                if !missing.is_empty() {
                    if decision < Decision::Require {
                        decision = Decision::Require;
                    }
                    reasons.push(Reason {
                        rule_id: rule.id.clone(),
                        code: "evidence_missing",
                        paths: missing,
                    });
                }
                if satisfied {
                    reasons.push(Reason {
                        rule_id: rule.id.clone(),
                        code: "requirements_satisfied",
                        paths: Vec::new(),
                    });
                }
            }
        }
    }

    matched_rules.sort();
    matched_rules.dedup();
    Outcome {
        decision,
        reasons,
        matched_rules,
        checked_rules,
    }
}

/// A blocked outcome for input that could not even be evaluated.
/// Checking fails closed: malformed rules or calls never produce ALLOW.
pub fn blocked_for_input(code: &'static str) -> Outcome {
    blocked_for_input_checked(code, 0)
}

pub fn blocked_for_input_checked(code: &'static str, checked_rules: usize) -> Outcome {
    Outcome {
        decision: Decision::Block,
        reasons: vec![Reason {
            rule_id: "-".to_string(),
            code,
            paths: Vec::new(),
        }],
        matched_rules: Vec::new(),
        checked_rules,
    }
}
