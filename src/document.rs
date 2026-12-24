//! Rule, correction, and tool-call documents: strict shapes, narrow
//! identifiers, and one small condition language.
//!
//! Security posture, applied uniformly:
//! - unknown fields are rejected, never ignored, in rule and correction
//!   documents and at the top level of a tool call;
//! - identifiers (rule ids, tool names, people, methods, issuers) are
//!   conservative lowercase ASCII, so unicode lookalikes, whitespace,
//!   and casing variants cannot impersonate a known name;
//! - there are no wildcards anywhere: a rule names one exact tool and
//!   explicit field conditions;
//! - string comparisons trim surrounding whitespace and fold ASCII
//!   case, so `" Email "` cannot slip past a trigger written for
//!   `"email"`; a non-ASCII value compared against an ASCII rule value
//!   is treated as invalid rather than merely unequal. Evidence bound
//!   with `equals_arg` is the exception: strings must match exactly.

use crate::hash::{hash_equal, rule_approval_hash, valid_hash};
use crate::json::{compare_numbers, Error, Value};
use crate::time::parse_utc;
use std::cmp::Ordering;

pub const MAX_RULE_LIFETIME_SECONDS: i64 = 366 * 86_400;
pub const MAX_CONDITIONS_PER_LIST: usize = 32;

fn err(code: &'static str, message: impl Into<String>) -> Error {
    Error::new(code, message.into())
}

/// Conservative identifier: lowercase ASCII letters, digits, `.`, `_`,
/// `-`; starts with a letter or digit; no empty dot segments; no
/// trailing separator. Rejects unicode, whitespace, and uppercase.
pub fn valid_identifier(text: &str) -> bool {
    if text.is_empty() || text.len() > 128 {
        return false;
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let first = text.as_bytes()[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if text.ends_with(['.', '_', '-']) || text.contains("..") {
        return false;
    }
    true
}

/// Field path such as `args.vendor_id` or `evidence.verification.method`.
/// The first segment names the document section; later segments are
/// lowercase snake-case field names.
pub fn valid_path(text: &str) -> bool {
    if text.is_empty() || text.len() > 128 {
        return false;
    }
    let segments: Vec<&str> = text.split('.').collect();
    if segments.len() < 2 || segments.len() > 8 {
        return false;
    }
    if !matches!(segments[0], "args" | "evidence" | "context") {
        return false;
    }
    segments[1..].iter().all(|segment| {
        !segment.is_empty()
            && segment.len() <= 64
            && segment.as_bytes()[0].is_ascii_lowercase()
            && segment
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    })
}

fn valid_rule_string(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && text.bytes().all(|b| (0x20..=0x7e).contains(&b))
        && text.trim() == text
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Neq,
    Exists,
    Missing,
    Contains,
    In,
    Gt,
    Gte,
    Lt,
    Lte,
    NonemptyString,
    FreshWithinSeconds,
}

impl Op {
    pub fn parse(text: &str) -> Option<Op> {
        Some(match text {
            "eq" => Op::Eq,
            "neq" => Op::Neq,
            "exists" => Op::Exists,
            "missing" => Op::Missing,
            "contains" => Op::Contains,
            "in" => Op::In,
            "gt" => Op::Gt,
            "gte" => Op::Gte,
            "lt" => Op::Lt,
            "lte" => Op::Lte,
            "nonempty_string" => Op::NonemptyString,
            "fresh_within_seconds" => Op::FreshWithinSeconds,
            _ => return None,
        })
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Op::Eq => "eq",
            Op::Neq => "neq",
            Op::Exists => "exists",
            Op::Missing => "missing",
            Op::Contains => "contains",
            Op::In => "in",
            Op::Gt => "gt",
            Op::Gte => "gte",
            Op::Lt => "lt",
            Op::Lte => "lte",
            Op::NonemptyString => "nonempty_string",
            Op::FreshWithinSeconds => "fresh_within_seconds",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    pub path: String,
    pub op: Op,
    pub value: Option<Value>,
    /// Compare against another field of the same tool call instead of a
    /// literal. This is how evidence is bound to the call it approves.
    pub equals_arg: Option<String>,
}

impl Condition {
    pub fn to_value(&self) -> Value {
        let mut entries = vec![
            ("path".to_string(), Value::String(self.path.clone())),
            (
                "op".to_string(),
                Value::String(self.op.as_str().to_string()),
            ),
        ];
        if let Some(value) = &self.value {
            entries.push(("value".to_string(), value.clone()));
        }
        if let Some(other) = &self.equals_arg {
            entries.push(("equals_arg".to_string(), Value::String(other.clone())));
        }
        Value::Object(entries)
    }
}

fn reject_unknown_keys(
    entries: &[(String, Value)],
    allowed: &[&str],
    what: &str,
) -> Result<(), Error> {
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            return Err(err(
                "unknown_field",
                format!("{what} contains a field that is not part of the format"),
            ));
        }
    }
    Ok(())
}

fn required<'a>(doc: &'a Value, key: &str, what: &str) -> Result<&'a Value, Error> {
    doc.get(key).ok_or_else(|| {
        err(
            "missing_field",
            format!("{what} is missing a required field: {key}"),
        )
    })
}

fn required_identifier(doc: &Value, key: &str, what: &str) -> Result<String, Error> {
    let value = required(doc, key, what)?;
    let text = value.as_str().ok_or_else(|| {
        err(
            "invalid_field",
            format!("{what} field {key} must be a string"),
        )
    })?;
    if !valid_identifier(text) {
        return Err(err(
            "invalid_identifier",
            format!("{what} field {key} must be a conservative lowercase ASCII identifier"),
        ));
    }
    Ok(text.to_string())
}

fn optional_identifier(doc: &Value, key: &str, what: &str) -> Result<Option<String>, Error> {
    match doc.get(key) {
        None => Ok(None),
        Some(_) => Ok(Some(required_identifier(doc, key, what)?)),
    }
}

fn required_timestamp(doc: &Value, key: &str, what: &str) -> Result<i64, Error> {
    let value = required(doc, key, what)?;
    let text = value.as_str().ok_or_else(|| {
        err(
            "invalid_field",
            format!("{what} field {key} must be a timestamp string"),
        )
    })?;
    parse_utc(text).ok_or_else(|| {
        err(
            "invalid_timestamp",
            format!("{what} field {key} must look like 2027-01-31T12:00:00Z"),
        )
    })
}

fn optional_timestamp(doc: &Value, key: &str, what: &str) -> Result<Option<i64>, Error> {
    match doc.get(key) {
        None => Ok(None),
        Some(_) => Ok(Some(required_timestamp(doc, key, what)?)),
    }
}

pub fn parse_condition(doc: &Value) -> Result<Condition, Error> {
    let entries = doc
        .as_object()
        .ok_or_else(|| err("invalid_condition", "a condition must be an object"))?;
    reject_unknown_keys(entries, &["path", "op", "value", "equals_arg"], "condition")?;
    let path = required(doc, "path", "condition")?
        .as_str()
        .ok_or_else(|| err("invalid_condition", "condition path must be a string"))?;
    if !valid_path(path) {
        return Err(err(
            "invalid_path",
            "condition path must look like args.field_name or evidence.section.field",
        ));
    }
    let op_text = required(doc, "op", "condition")?
        .as_str()
        .ok_or_else(|| err("invalid_condition", "condition op must be a string"))?;
    let op = Op::parse(op_text)
        .ok_or_else(|| err("invalid_condition", "condition op is not supported"))?;
    let value = doc.get("value").cloned();
    let equals_arg = match doc.get("equals_arg") {
        None => None,
        Some(v) => {
            let text = v.as_str().ok_or_else(|| {
                err(
                    "invalid_condition",
                    "equals_arg must be a field path string",
                )
            })?;
            if !valid_path(text) {
                return Err(err("invalid_path", "equals_arg must be a valid field path"));
            }
            Some(text.to_string())
        }
    };
    validate_condition_shape(op, &value, &equals_arg)?;
    if let Some(other) = &equals_arg {
        if other == path || !other.starts_with("args.") || !path.starts_with("evidence.") {
            return Err(err(
                "invalid_condition",
                "equals_arg must bind an evidence field to a different args field",
            ));
        }
    }
    Ok(Condition {
        path: path.to_string(),
        op,
        value,
        equals_arg,
    })
}

fn validate_condition_shape(
    op: Op,
    value: &Option<Value>,
    equals_arg: &Option<String>,
) -> Result<(), Error> {
    let bad = |message: &str| err("invalid_condition", message.to_string());
    match op {
        Op::Exists | Op::Missing | Op::NonemptyString => {
            if value.is_some() || equals_arg.is_some() {
                return Err(bad("this op takes neither value nor equals_arg"));
            }
        }
        Op::Eq => {
            if value.is_some() == equals_arg.is_some() {
                return Err(bad("eq takes exactly one of value or equals_arg"));
            }
            if let Some(v) = value {
                validate_scalar_rule_value(v)?;
            }
        }
        Op::Neq | Op::Contains | Op::Gt | Op::Gte | Op::Lt | Op::Lte => {
            if equals_arg.is_some() {
                return Err(bad("equals_arg is only supported with eq"));
            }
            let v = value
                .as_ref()
                .ok_or_else(|| bad("this op requires a value"))?;
            match op {
                Op::Contains => {
                    let text = v
                        .as_str()
                        .ok_or_else(|| bad("contains requires a string value"))?;
                    if !valid_rule_string(text) {
                        return Err(bad("contains value must be printable ASCII"));
                    }
                }
                Op::Gt | Op::Gte | Op::Lt | Op::Lte => {
                    if !matches!(v, Value::Number(_)) {
                        return Err(bad("numeric comparison requires a number value"));
                    }
                }
                _ => validate_scalar_rule_value(v)?,
            }
        }
        Op::In => {
            if equals_arg.is_some() {
                return Err(bad("equals_arg is only supported with eq"));
            }
            let items = value
                .as_ref()
                .and_then(Value::as_array)
                .ok_or_else(|| bad("in requires an array value"))?;
            if items.is_empty() || items.len() > 32 {
                return Err(bad("in requires between 1 and 32 candidate values"));
            }
            for item in items {
                validate_scalar_rule_value(item)?;
            }
            let kind = items[0].type_name();
            if items.iter().any(|item| item.type_name() != kind) {
                return Err(bad("in candidate values must all be the same type"));
            }
        }
        Op::FreshWithinSeconds => {
            if equals_arg.is_some() {
                return Err(bad("equals_arg is only supported with eq"));
            }
            let seconds = value
                .as_ref()
                .and_then(|v| match v {
                    Value::Number(n) => n.parse::<i64>().ok(),
                    _ => None,
                })
                .ok_or_else(|| bad("fresh_within_seconds requires an integer value"))?;
            if !(1..=31 * 86_400).contains(&seconds) {
                return Err(bad(
                    "fresh_within_seconds must be between 1 second and 31 days",
                ));
            }
        }
    }
    Ok(())
}

fn validate_scalar_rule_value(value: &Value) -> Result<(), Error> {
    match value {
        Value::String(text) => {
            if valid_rule_string(text) {
                Ok(())
            } else {
                Err(err(
                    "invalid_condition",
                    "rule string values must be printable ASCII without surrounding whitespace",
                ))
            }
        }
        Value::Bool(_) | Value::Number(_) => Ok(()),
        _ => Err(err(
            "invalid_condition",
            "rule values must be a string, boolean, or number",
        )),
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum ConditionRole {
    Gate,
    Requirement,
}

pub fn validate_condition_role(condition: &Condition, role: ConditionRole) -> Result<(), Error> {
    let root = condition.path.split('.').next().unwrap_or("");
    match role {
        ConditionRole::Gate => {
            if root == "evidence" {
                return Err(err(
                    "invalid_condition",
                    "scope and match conditions must inspect args or context, not evidence",
                ));
            }
            if matches!(condition.op, Op::Missing | Op::Exists) {
                return Err(err(
                    "invalid_condition",
                    "scope and match conditions must not trigger on absence or presence alone",
                ));
            }
            if condition.equals_arg.is_some() {
                return Err(err(
                    "invalid_condition",
                    "equals_arg is only allowed on evidence requirements",
                ));
            }
        }
        ConditionRole::Requirement => {
            if matches!(
                condition.op,
                Op::Neq | Op::Contains | Op::Missing | Op::Exists
            ) {
                return Err(err(
                    "invalid_condition",
                    "a requirement must state positive evidence, not a negation or substring",
                ));
            }
        }
    }
    Ok(())
}

pub fn parse_condition_list(doc: &Value, key: &str, what: &str) -> Result<Vec<Condition>, Error> {
    let items = required(doc, key, what)?.as_array().ok_or_else(|| {
        err(
            "invalid_field",
            format!("{what} field {key} must be an array"),
        )
    })?;
    if items.len() > MAX_CONDITIONS_PER_LIST {
        return Err(err(
            "invalid_field",
            format!("{what} field {key} has too many conditions"),
        ));
    }
    items.iter().map(parse_condition).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Candidate,
    Approved,
    Revoked,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Candidate => "candidate",
            Status::Approved => "approved",
            Status::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Forbid,
    Require(Vec<Condition>),
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub id: String,
    pub status: Status,
    pub tool: String,
    pub scope_fields: Vec<Condition>,
    pub match_conditions: Vec<Condition>,
    /// Alternative triggers: the rule matches when any one holds.
    /// This is how max_amount expresses "over the limit OR below
    /// zero" as one forbid rule.
    pub match_any: Vec<Condition>,
    pub template: Option<String>,
    pub action: Action,
    pub created_at: i64,
    pub expires_at: i64,
    pub proposed_by: String,
    pub approver: Option<String>,
    pub approved_at: Option<i64>,
    pub approved_hash: Option<String>,
    pub revoked_at: Option<i64>,
}

const RULE_KEYS: &[&str] = &[
    "version",
    "id",
    "status",
    "tool",
    "scope_fields",
    "match",
    "match_any",
    "action",
    "created_at",
    "expires_at",
    "proposed_by",
    "approver",
    "approved_at",
    "approved_hash",
    "revoked_by",
    "revoked_at",
    "revoke_reason",
    "description",
    "template",
];

pub fn parse_rule(doc: &Value) -> Result<Rule, Error> {
    let entries = doc
        .as_object()
        .ok_or_else(|| err("invalid_rule", "a rule must be a JSON object"))?;
    reject_unknown_keys(entries, RULE_KEYS, "rule")?;

    match required(doc, "version", "rule")? {
        Value::Number(n) if n == "1" => {}
        _ => return Err(err("invalid_rule", "rule version must be 1")),
    }
    let id = required_identifier(doc, "id", "rule")?;
    let tool = required_identifier(doc, "tool", "rule")?;
    let status_text = required(doc, "status", "rule")?
        .as_str()
        .ok_or_else(|| err("invalid_rule", "rule status must be a string"))?;
    let status = match status_text {
        "candidate" => Status::Candidate,
        "approved" => Status::Approved,
        "revoked" => Status::Revoked,
        _ => {
            return Err(err(
                "invalid_rule",
                "rule status must be candidate, approved, or revoked",
            ))
        }
    };
    let scope_fields = parse_condition_list(doc, "scope_fields", "rule")?;
    let match_conditions = parse_condition_list(doc, "match", "rule")?;
    let match_any = match doc.get("match_any") {
        None => Vec::new(),
        Some(_) => parse_condition_list(doc, "match_any", "rule")?,
    };
    for condition in scope_fields
        .iter()
        .chain(match_conditions.iter())
        .chain(match_any.iter())
    {
        validate_condition_role(condition, ConditionRole::Gate)?;
    }
    if match_conditions.is_empty() && match_any.is_empty() {
        return Err(err(
            "invalid_rule",
            "a rule needs at least one match condition; tool-wide rules are not accepted",
        ));
    }
    if match_any.len() == 1 {
        return Err(err(
            "invalid_rule",
            "match_any needs at least two alternatives; use match for one condition",
        ));
    }
    let action = parse_action(required(doc, "action", "rule")?)?;
    let created_at = required_timestamp(doc, "created_at", "rule")?;
    let expires_at = required_timestamp(doc, "expires_at", "rule")?;
    if expires_at <= created_at {
        return Err(err("invalid_rule", "expires_at must be after created_at"));
    }
    if expires_at - created_at > MAX_RULE_LIFETIME_SECONDS {
        return Err(err(
            "invalid_rule",
            "a rule may live at most 366 days; re-approve instead of writing permanent rules",
        ));
    }
    let proposed_by = required_identifier(doc, "proposed_by", "rule")?;
    let approver = optional_identifier(doc, "approver", "rule")?;
    let approved_at = optional_timestamp(doc, "approved_at", "rule")?;
    let revoked_by = optional_identifier(doc, "revoked_by", "rule")?;
    let revoked_at = optional_timestamp(doc, "revoked_at", "rule")?;
    let revoke_reason = optional_identifier(doc, "revoke_reason", "rule")?;
    if let Some(description) = doc.get("description") {
        let text = description
            .as_str()
            .ok_or_else(|| err("invalid_rule", "description must be a string"))?;
        if text.is_empty() || text.len() > 500 || !text.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(err(
                "invalid_rule",
                "description must be printable ASCII, at most 500 characters",
            ));
        }
    }
    let template = optional_identifier(doc, "template", "rule")?;
    if let Some(template) = &template {
        if !matches!(
            template.as_str(),
            "require_verification" | "max_amount" | "forbid_untrusted_value" | "require_escalation"
        ) {
            return Err(err("invalid_rule", "rule template is not a known template"));
        }
    }
    validate_template_invariants(template.as_deref(), &action, &match_conditions, &match_any)?;
    let approved_hash = match doc.get("approved_hash") {
        None => None,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| err("invalid_rule", "approved_hash must be a sha256 hash string"))?;
            if !valid_hash(text) {
                return Err(err(
                    "invalid_rule",
                    "approved_hash must look like sha256:<64 lowercase hex digits>",
                ));
            }
            Some(text.to_string())
        }
    };
    if approver.as_deref() == Some(proposed_by.as_str()) {
        return Err(err(
            "invalid_rule",
            "the approver must differ from the person who proposed the correction",
        ));
    }

    // Lifecycle consistency: the recorded state must tell one story.
    match status {
        Status::Candidate => {
            if approver.is_some()
                || approved_at.is_some()
                || approved_hash.is_some()
                || revoked_by.is_some()
                || revoked_at.is_some()
                || revoke_reason.is_some()
            {
                return Err(err(
                    "invalid_rule",
                    "a candidate rule must not carry approval or revocation fields",
                ));
            }
        }
        Status::Approved => {
            if approver.is_none() || approved_at.is_none() || approved_hash.is_none() {
                return Err(err(
                    "invalid_rule",
                    "an approved rule must record approver, approved_at, and approved_hash; approve a candidate instead of writing approval fields by hand",
                ));
            }
            if revoked_by.is_some() || revoked_at.is_some() || revoke_reason.is_some() {
                return Err(err(
                    "invalid_rule",
                    "an approved rule must not carry revocation fields",
                ));
            }
            let approved = approved_at.expect("checked above");
            if approved < created_at || approved >= expires_at {
                return Err(err(
                    "invalid_rule",
                    "approved_at must fall within the rule lifetime",
                ));
            }
        }
        Status::Revoked => {
            if revoked_by.is_none() || revoked_at.is_none() || revoke_reason.is_none() {
                return Err(err(
                    "invalid_rule",
                    "a revoked rule must record revoked_by, revoked_at, and revoke_reason",
                ));
            }
            if let Some(approved) = approved_at {
                if approver.is_none() || approved < created_at || approved >= expires_at {
                    return Err(err(
                        "invalid_rule",
                        "approval fields on a revoked rule are inconsistent",
                    ));
                }
            } else if approver.is_some() {
                return Err(err(
                    "invalid_rule",
                    "approval fields on a revoked rule are inconsistent",
                ));
            }
            let revoked = revoked_at.expect("checked above");
            if let Some(approved) = approved_at {
                if revoked < approved {
                    return Err(err(
                        "invalid_rule",
                        "revoked_at must not precede approved_at",
                    ));
                }
            }
            if revoked < created_at {
                return Err(err(
                    "invalid_rule",
                    "revoked_at must not precede created_at",
                ));
            }
        }
    }

    // The approval stamp covers the rule body, the approver, and the
    // approval time. Editing any of them after approval — widening
    // scope, weakening a requirement, extending expiry, swapping the
    // approver — breaks the hash and the rule stops validating, so
    // check fails closed instead of enforcing an unapproved edit.
    // A rule that was approved and later revoked keeps its stamp.
    if approver.is_some() {
        match &approved_hash {
            Some(stamp) if hash_equal(stamp, &rule_approval_hash(doc)) => {}
            _ => {
                return Err(err(
                    "approval_hash_mismatch",
                    "approved_hash does not match the rule contents; the rule was changed after approval or never approved through approve",
                ))
            }
        }
    } else if approved_hash.is_some() {
        return Err(err(
            "invalid_rule",
            "approved_hash without an approver is inconsistent",
        ));
    }

    Ok(Rule {
        id,
        status,
        tool,
        scope_fields,
        match_conditions,
        match_any,
        template,
        action,
        created_at,
        expires_at,
        proposed_by,
        approver,
        approved_at,
        approved_hash,
        revoked_at,
    })
}

/// A template label is a promise about the rule body. A hand-written
/// rule may not claim `require_verification` while quietly dropping
/// the bound_value requirement that stops evidence replay, nor claim
/// `max_amount` without the non-negative floor. Rules without a
/// template label stay fully general.
fn validate_template_invariants(
    template: Option<&str>,
    action: &Action,
    match_conditions: &[Condition],
    match_any: &[Condition],
) -> Result<(), Error> {
    if template == Some("max_amount") {
        // The cap is a forbid over two alternatives on the same amount
        // field: over the limit, or below zero. Either one missing
        // means the label is lying about the protection.
        let ceiling = match_any.iter().find(|c| {
            c.path.starts_with("args.")
                && c.op == Op::Gt
                && matches!(&c.value, Some(Value::Number(n)) if compare_numbers(n, "0") == Some(Ordering::Greater))
        });
        let floor_ok = match ceiling {
            Some(ceiling) => match_any.iter().any(|c| {
                c.path == ceiling.path
                    && c.op == Op::Lt
                    && matches!(&c.value, Some(Value::Number(n)) if compare_numbers(n, "0") == Some(Ordering::Equal))
            }),
            None => false,
        };
        // Exactly the two alternatives, and no extra match trigger:
        // a hand-written "max_amount" that only fires for email
        // traffic is not a cap, whatever its label claims.
        if !matches!(action, Action::Forbid)
            || ceiling.is_none()
            || !floor_ok
            || match_any.len() != 2
            || !match_conditions.is_empty()
        {
            return Err(err(
                "invalid_rule",
                "max_amount requires a forbid action with exactly the match_any alternatives amount gt limit and amount lt 0 on the same field, and no extra match conditions",
            ));
        }
        return Ok(());
    }
    let requirements = match action {
        Action::Require(requirements) => requirements,
        Action::Forbid => {
            if matches!(
                template,
                Some("require_verification" | "require_escalation")
            ) {
                return Err(err(
                    "invalid_rule",
                    "this template compiles to a require action, not forbid",
                ));
            }
            return Ok(());
        }
    };
    if matches!(
        template,
        Some("require_verification" | "require_escalation")
    ) {
        // The label promises the whole compiled shape, not one
        // requirement: bound_value tied to args AND non-empty (an
        // empty destination with empty evidence must not ALLOW), an
        // artifact, an issuer, and a freshness window.
        let bound = requirements.iter().find(|c| {
            c.path.starts_with("evidence.")
                && c.path.ends_with(".bound_value")
                && c.op == Op::Eq
                && c.equals_arg
                    .as_deref()
                    .map(|target| target.starts_with("args."))
                    .unwrap_or(false)
        });
        // Every promised field must live in the same evidence section
        // as bound_value. Matching by suffix alone would accept
        // `args.artifact_id`, which the caller writes itself.
        let section = bound.and_then(|b| b.path.strip_suffix(".bound_value"));
        let has = |field: &str, op: Op| {
            section.is_some_and(|section| {
                let path = format!("{section}.{field}");
                requirements.iter().any(|c| c.path == path && c.op == op)
            })
        };
        let complete = bound.is_some()
            && requirements
                .iter()
                .any(|c| Some(&c.path) == bound.map(|b| &b.path) && c.op == Op::NonemptyString)
            && has("artifact_id", Op::NonemptyString)
            && has("issuer", Op::Eq)
            && section.is_some_and(|section| {
                requirements.iter().any(|c| {
                    c.op == Op::FreshWithinSeconds
                        && c.path
                            .strip_prefix(section)
                            .is_some_and(|rest| rest.starts_with('.'))
                })
            });
        if !complete {
            return Err(err(
                "invalid_rule",
                "this template requires bound_value tied to an args field and non-empty, plus artifact_id, issuer, and freshness requirements",
            ));
        }
    }
    Ok(())
}

fn parse_action(doc: &Value) -> Result<Action, Error> {
    let entries = doc
        .as_object()
        .ok_or_else(|| err("invalid_rule", "rule action must be an object"))?;
    reject_unknown_keys(entries, &["type", "requirements"], "action")?;
    let kind = required(doc, "type", "action")?
        .as_str()
        .ok_or_else(|| err("invalid_rule", "action type must be a string"))?;
    match kind {
        "forbid" => {
            if doc.get("requirements").is_some() {
                return Err(err("invalid_rule", "a forbid action takes no requirements"));
            }
            Ok(Action::Forbid)
        }
        "require" => {
            let requirements = parse_condition_list(doc, "requirements", "action")?;
            for condition in &requirements {
                validate_condition_role(condition, ConditionRole::Requirement)?;
            }
            if requirements.is_empty() {
                return Err(err(
                    "invalid_rule",
                    "a require action needs at least one requirement",
                ));
            }
            Ok(Action::Require(requirements))
        }
        _ => Err(err("invalid_rule", "action type must be forbid or require")),
    }
}

/// A rule file holds one rule object or an array of rule objects.
pub fn parse_rule_document(doc: &Value) -> Result<Vec<Rule>, Error> {
    match doc {
        Value::Object(_) => Ok(vec![parse_rule(doc)?]),
        Value::Array(items) => {
            if items.is_empty() || items.len() > 256 {
                return Err(err(
                    "invalid_rule",
                    "a rule array must hold between 1 and 256 rules",
                ));
            }
            let rules: Vec<Rule> = items.iter().map(parse_rule).collect::<Result<_, _>>()?;
            let mut seen: Vec<&str> = Vec::new();
            for rule in &rules {
                if seen.contains(&rule.id.as_str()) {
                    return Err(err(
                        "duplicate_rule_id",
                        "two rules share the same id; ids must be unique in a checked set",
                    ));
                }
                seen.push(rule.id.as_str());
            }
            Ok(rules)
        }
        _ => Err(err(
            "invalid_rule",
            "a rule file must hold a rule object or an array of rules",
        )),
    }
}

#[derive(Debug, Clone)]
pub struct ToolCall {
    pub tool: String,
    pub args: Value,
    pub evidence: Value,
    pub context: Value,
}

const CALL_KEYS: &[&str] = &["tool", "args", "evidence", "context", "actor"];

pub fn parse_tool_call(doc: &Value) -> Result<ToolCall, Error> {
    let entries = doc
        .as_object()
        .ok_or_else(|| err("invalid_call", "a tool call must be a JSON object"))?;
    reject_unknown_keys(entries, CALL_KEYS, "tool call")?;
    let tool = required_identifier(doc, "tool", "tool call")?;
    let args = required(doc, "args", "tool call")?.clone();
    if args.as_object().is_none() {
        return Err(err("invalid_call", "tool call args must be an object"));
    }
    let section = |key: &str| -> Result<Value, Error> {
        match doc.get(key) {
            None => Ok(Value::Object(Vec::new())),
            Some(value) => {
                if value.as_object().is_none() {
                    return Err(err(
                        "invalid_call",
                        format!("tool call {key} must be an object"),
                    ));
                }
                Ok(value.clone())
            }
        }
    };
    let evidence = section("evidence")?;
    let context = section("context")?;
    if let Some(actor) = doc.get("actor") {
        let text = actor
            .as_str()
            .ok_or_else(|| err("invalid_call", "tool call actor must be a string"))?;
        if text.trim().is_empty()
            || text.chars().count() > 128
            || crate::json::has_invisible_controls(text)
        {
            return Err(err(
                "invalid_call",
                "tool call actor must be visible text, at most 128 characters",
            ));
        }
    }
    Ok(ToolCall {
        tool,
        args,
        evidence,
        context,
    })
}

impl ToolCall {
    /// Resolve `args.a.b`, `evidence.a.b`, or `context.a.b`.
    /// `Lookup::Invalid` means an intermediate value exists but is not
    /// an object: the shape is confused, which callers treat as a
    /// failure, never as absence.
    pub fn lookup(&self, path: &str) -> Lookup<'_> {
        let mut segments = path.split('.');
        let root = match segments.next() {
            Some("args") => &self.args,
            Some("evidence") => &self.evidence,
            Some("context") => &self.context,
            _ => return Lookup::Invalid,
        };
        let mut current = root;
        for segment in segments {
            match current {
                Value::Object(_) => match current.get(segment) {
                    Some(value) => current = value,
                    None => return Lookup::Missing,
                },
                _ => return Lookup::Invalid,
            }
        }
        if matches!(current, Value::Null) {
            Lookup::Missing
        } else {
            Lookup::Present(current)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Lookup<'a> {
    Present(&'a Value),
    Missing,
    Invalid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CondOutcome {
    True,
    False,
    Missing,
    /// Present but the wrong shape or type. Fail-closed callers treat
    /// this as a violation, not as a non-match.
    Invalid,
}

fn normalize_string(text: &str) -> String {
    text.trim().to_ascii_lowercase()
}

/// Scalar equality with the string normalization described at the top of
/// this module. Returns `None` for a type/shape confusion.
fn scalar_equal(actual: &Value, expected: &Value) -> Option<bool> {
    match (actual, expected) {
        (Value::String(a), Value::String(b)) => {
            if !a.is_ascii() {
                // A non-ASCII lookalike of an ASCII rule value is a
                // confusion attempt, not a different value.
                return None;
            }
            Some(normalize_string(a) == normalize_string(b))
        }
        (Value::Bool(a), Value::Bool(b)) => Some(a == b),
        (Value::Number(a), Value::Number(b)) => {
            compare_numbers(a, b).map(|ord| ord == Ordering::Equal)
        }
        _ => None,
    }
}

pub fn evaluate_condition(condition: &Condition, call: &ToolCall, now: i64) -> CondOutcome {
    let lookup = call.lookup(&condition.path);
    match condition.op {
        Op::Exists => match lookup {
            Lookup::Present(_) => CondOutcome::True,
            Lookup::Missing => CondOutcome::False,
            Lookup::Invalid => CondOutcome::Invalid,
        },
        Op::Missing => match lookup {
            Lookup::Present(_) => CondOutcome::False,
            Lookup::Missing => CondOutcome::True,
            Lookup::Invalid => CondOutcome::Invalid,
        },
        Op::NonemptyString => match lookup {
            Lookup::Present(Value::String(text)) => {
                if text.chars().any(|c| c.is_alphanumeric()) {
                    CondOutcome::True
                } else {
                    CondOutcome::False
                }
            }
            Lookup::Present(_) => CondOutcome::Invalid,
            Lookup::Missing => CondOutcome::Missing,
            Lookup::Invalid => CondOutcome::Invalid,
        },
        Op::FreshWithinSeconds => {
            let limit = match &condition.value {
                Some(Value::Number(n)) => n.parse::<i64>().unwrap_or(0),
                _ => 0,
            };
            match lookup {
                Lookup::Present(Value::String(text)) => match parse_utc(text) {
                    Some(stamp) => {
                        let age = now - stamp;
                        if age < -300 {
                            // Evidence dated in the future is not stale,
                            // it is wrong.
                            CondOutcome::Invalid
                        } else if age <= limit {
                            CondOutcome::True
                        } else {
                            CondOutcome::False
                        }
                    }
                    None => CondOutcome::Invalid,
                },
                Lookup::Present(_) => CondOutcome::Invalid,
                Lookup::Missing => CondOutcome::Missing,
                Lookup::Invalid => CondOutcome::Invalid,
            }
        }
        Op::Eq | Op::Neq => {
            let actual = match lookup {
                Lookup::Present(v) => v,
                Lookup::Missing => return CondOutcome::Missing,
                Lookup::Invalid => return CondOutcome::Invalid,
            };
            let expected_owned;
            let expected = if let Some(other_path) = &condition.equals_arg {
                match call.lookup(other_path) {
                    Lookup::Present(v) => v,
                    Lookup::Missing => return CondOutcome::Missing,
                    Lookup::Invalid => return CondOutcome::Invalid,
                }
            } else {
                expected_owned = condition.value.clone().unwrap_or(Value::Null);
                &expected_owned
            };
            // Bindings compare byte for byte, vendor identity included.
            // Folding case or trimming here would let evidence for one
            // destination cover another (account refs, vendor ids and
            // wallet addresses can be case-sensitive), while the tool
            // receives the raw value. Scope and trigger matching still
            // fold, so a differently-cased call stays in scope and then
            // fails closed on the binding instead of slipping past.
            let equal = match (actual, expected) {
                (Value::String(a), Value::String(b)) if condition.equals_arg.is_some() => {
                    Some(a == b)
                }
                _ => scalar_equal(actual, expected),
            };
            match equal {
                Some(true) => {
                    if condition.op == Op::Eq {
                        CondOutcome::True
                    } else {
                        CondOutcome::False
                    }
                }
                Some(false) => {
                    if condition.op == Op::Eq {
                        CondOutcome::False
                    } else {
                        CondOutcome::True
                    }
                }
                None => CondOutcome::Invalid,
            }
        }
        Op::Contains => {
            let needle = match &condition.value {
                Some(Value::String(s)) => normalize_string(s),
                _ => return CondOutcome::Invalid,
            };
            match lookup {
                Lookup::Present(Value::String(text)) => {
                    if !text.is_ascii() {
                        CondOutcome::Invalid
                    } else if normalize_string(text).contains(&needle) {
                        CondOutcome::True
                    } else {
                        CondOutcome::False
                    }
                }
                Lookup::Present(Value::Array(items)) => {
                    let mut saw_invalid = false;
                    for item in items {
                        match item {
                            Value::String(text) if text.is_ascii() => {
                                if normalize_string(text) == needle {
                                    return CondOutcome::True;
                                }
                            }
                            _ => saw_invalid = true,
                        }
                    }
                    if saw_invalid {
                        CondOutcome::Invalid
                    } else {
                        CondOutcome::False
                    }
                }
                Lookup::Present(_) => CondOutcome::Invalid,
                Lookup::Missing => CondOutcome::Missing,
                Lookup::Invalid => CondOutcome::Invalid,
            }
        }
        Op::In => {
            let actual = match lookup {
                Lookup::Present(v) => v,
                Lookup::Missing => return CondOutcome::Missing,
                Lookup::Invalid => return CondOutcome::Invalid,
            };
            let items = match &condition.value {
                Some(Value::Array(items)) => items,
                _ => return CondOutcome::Invalid,
            };
            let mut saw_invalid = false;
            for item in items {
                match scalar_equal(actual, item) {
                    Some(true) => return CondOutcome::True,
                    Some(false) => {}
                    None => saw_invalid = true,
                }
            }
            if saw_invalid {
                CondOutcome::Invalid
            } else {
                CondOutcome::False
            }
        }
        Op::Gt | Op::Gte | Op::Lt | Op::Lte => {
            let actual = match lookup {
                Lookup::Present(Value::Number(n)) => n.clone(),
                Lookup::Present(_) => return CondOutcome::Invalid,
                Lookup::Missing => return CondOutcome::Missing,
                Lookup::Invalid => return CondOutcome::Invalid,
            };
            let bound = match &condition.value {
                Some(Value::Number(n)) => n.clone(),
                _ => return CondOutcome::Invalid,
            };
            match compare_numbers(&actual, &bound) {
                Some(ord) => {
                    let holds = match condition.op {
                        Op::Gt => ord == Ordering::Greater,
                        Op::Gte => ord != Ordering::Less,
                        Op::Lt => ord == Ordering::Less,
                        Op::Lte => ord != Ordering::Greater,
                        _ => unreachable!(),
                    };
                    if holds {
                        CondOutcome::True
                    } else {
                        CondOutcome::False
                    }
                }
                None => CondOutcome::Invalid,
            }
        }
    }
}
