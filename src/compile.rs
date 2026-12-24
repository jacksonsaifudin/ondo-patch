//! Compiling a human correction into a candidate rule, and moving a
//! rule through its lifecycle: candidate, then approved, then revoked.
//!
//! Compilation never approves. The person who writes the correction
//! and the person who approves the compiled rule are recorded
//! separately, and the approval step re-validates the whole document,
//! so a hand-edited rule cannot sneak past the checks a compiled one
//! went through.

use crate::document::{
    parse_condition_list, parse_rule, valid_identifier, valid_path, Condition, Op,
    MAX_RULE_LIFETIME_SECONDS,
};
use crate::hash::rule_approval_hash;
use crate::json::{Error, Value};
use crate::time::{format_utc, parse_utc};

fn err(code: &'static str, message: impl Into<String>) -> Error {
    Error::new(code, message.into())
}

fn reject_unknown(doc: &Value, allowed: &[&str]) -> Result<(), Error> {
    let entries = doc
        .as_object()
        .ok_or_else(|| err("invalid_correction", "a correction must be a JSON object"))?;
    for (key, _) in entries {
        if !allowed.contains(&key.as_str()) {
            return Err(err(
                "unknown_field",
                "correction contains a field that is not part of its template",
            ));
        }
    }
    Ok(())
}

fn req_str<'a>(doc: &'a Value, key: &str) -> Result<&'a str, Error> {
    doc.get(key).and_then(Value::as_str).ok_or_else(|| {
        err(
            "missing_field",
            format!("correction requires a string field: {key}"),
        )
    })
}

fn req_identifier(doc: &Value, key: &str) -> Result<String, Error> {
    let text = req_str(doc, key)?;
    if !valid_identifier(text) {
        return Err(err(
            "invalid_identifier",
            format!("correction field {key} must be a conservative lowercase ASCII identifier"),
        ));
    }
    Ok(text.to_string())
}

fn req_path(doc: &Value, key: &str) -> Result<String, Error> {
    let text = req_str(doc, key)?;
    if !valid_path(text) || !text.starts_with("args.") {
        return Err(err(
            "invalid_path",
            format!("correction field {key} must be a field path under args."),
        ));
    }
    Ok(text.to_string())
}

fn opt_evidence_prefix(doc: &Value, default: &str) -> Result<String, Error> {
    match doc.get("evidence_prefix") {
        None => Ok(default.to_string()),
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| err("invalid_correction", "evidence_prefix must be a string"))?;
            // A prefix is a path without its final field; validate by
            // appending a probe field.
            if !valid_path(&format!("{text}.probe")) || !text.starts_with("evidence.") {
                return Err(err(
                    "invalid_path",
                    "evidence_prefix must look like evidence.verification",
                ));
            }
            Ok(text.to_string())
        }
    }
}

fn opt_max_age(doc: &Value) -> Result<i64, Error> {
    match doc.get("max_age_seconds") {
        None => Ok(86_400),
        Some(Value::Number(n)) => {
            let seconds = n
                .parse::<i64>()
                .map_err(|_| err("invalid_correction", "max_age_seconds must be an integer"))?;
            if !(60..=7 * 86_400).contains(&seconds) {
                return Err(err(
                    "invalid_correction",
                    "max_age_seconds must be between 60 seconds and 7 days",
                ));
            }
            Ok(seconds)
        }
        Some(_) => Err(err(
            "invalid_correction",
            "max_age_seconds must be an integer",
        )),
    }
}

fn opt_scope_fields(doc: &Value) -> Result<Vec<Condition>, Error> {
    match doc.get("scope_fields") {
        None => Ok(Vec::new()),
        Some(_) => {
            let conditions = parse_condition_list(doc, "scope_fields", "correction")?;
            // A scope narrows a correction to named calls. It must
            // never be able to switch the correction off based on
            // evidence, absence, or a comparison against the very
            // field the correction guards.
            for condition in &conditions {
                if !condition.path.starts_with("args.")
                    || !matches!(condition.op, Op::Eq | Op::In)
                    || condition.equals_arg.is_some()
                {
                    return Err(err(
                        "invalid_correction",
                        "scope_fields must be eq or in conditions on args fields",
                    ));
                }
            }
            Ok(conditions)
        }
    }
}

fn reject_scope_on(scope_fields: &[Condition], guarded_path: &str) -> Result<(), Error> {
    if scope_fields.iter().any(|c| c.path == guarded_path) {
        return Err(err(
            "invalid_correction",
            "scope_fields must not inspect the guarded field itself",
        ));
    }
    Ok(())
}

/// bind_field is mandatory for evidence templates: without it,
/// verification for one destination replays for another inside its
/// freshness window.
fn req_bind_field(doc: &Value) -> Result<String, Error> {
    match doc.get("bind_field") {
        None => Err(err(
            "missing_field",
            "correction requires bind_field (for example args.new_account_ref) so evidence is tied to the exact value it approves",
        )),
        Some(_) => req_path(doc, "bind_field"),
    }
}

fn condition(path: &str, op: Op, value: Option<Value>, equals_arg: Option<&str>) -> Condition {
    Condition {
        path: path.to_string(),
        op,
        value,
        equals_arg: equals_arg.map(str::to_string),
    }
}

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

struct Common {
    id: String,
    tool: String,
    proposed_by: String,
    expires_at: i64,
    description: Option<String>,
}

fn parse_common(doc: &Value, now: i64) -> Result<Common, Error> {
    let id = req_identifier(doc, "id")?;
    let tool = req_identifier(doc, "tool")?;
    let proposed_by = req_identifier(doc, "proposed_by")?;
    let expires_text = req_str(doc, "expires_at")?;
    let expires_at = parse_utc(expires_text).ok_or_else(|| {
        err(
            "invalid_timestamp",
            "expires_at must look like 2027-01-31T12:00:00Z",
        )
    })?;
    if expires_at <= now {
        return Err(err(
            "invalid_correction",
            "expires_at must be in the future",
        ));
    }
    if expires_at - now > MAX_RULE_LIFETIME_SECONDS {
        return Err(err(
            "invalid_correction",
            "a rule may live at most 366 days; pick a nearer expiry and re-approve later",
        ));
    }
    let description = match doc.get("description") {
        None => None,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| err("invalid_correction", "description must be a string"))?;
            if text.is_empty()
                || text.len() > 500
                || !text.bytes().all(|b| (0x20..=0x7e).contains(&b))
            {
                return Err(err(
                    "invalid_correction",
                    "description must be printable ASCII, at most 500 characters",
                ));
            }
            Some(text.to_string())
        }
    };
    Ok(Common {
        id,
        tool,
        proposed_by,
        expires_at,
        description,
    })
}

fn assemble(
    common: &Common,
    template: &str,
    scope_fields: &[Condition],
    match_conditions: &[Condition],
    action: Value,
    now: i64,
) -> Result<Value, Error> {
    assemble_any(
        common,
        template,
        scope_fields,
        match_conditions,
        &[],
        action,
        now,
    )
}

fn assemble_any(
    common: &Common,
    template: &str,
    scope_fields: &[Condition],
    match_conditions: &[Condition],
    match_any: &[Condition],
    action: Value,
    now: i64,
) -> Result<Value, Error> {
    let conditions_value =
        |list: &[Condition]| Value::Array(list.iter().map(Condition::to_value).collect());
    let mut entries: Vec<(String, Value)> = vec![
        ("version".to_string(), Value::Number("1".to_string())),
        ("id".to_string(), text(&common.id)),
        ("status".to_string(), text("candidate")),
        ("tool".to_string(), text(&common.tool)),
        ("scope_fields".to_string(), conditions_value(scope_fields)),
        ("match".to_string(), conditions_value(match_conditions)),
        ("action".to_string(), action),
        ("created_at".to_string(), text(&format_utc(now))),
        (
            "expires_at".to_string(),
            text(&format_utc(common.expires_at)),
        ),
        ("proposed_by".to_string(), text(&common.proposed_by)),
        ("template".to_string(), text(template)),
    ];
    if !match_any.is_empty() {
        entries.push(("match_any".to_string(), conditions_value(match_any)));
    }
    if let Some(description) = &common.description {
        entries.push(("description".to_string(), text(description)));
    }
    let doc = Value::Object(entries);
    // A compiled rule must pass the same validation as a hand-written
    // one. If it does not, that is a compiler bug, reported as such.
    parse_rule(&doc).map_err(|e| {
        err(
            "compile_failed",
            format!("compiled rule did not validate: {}", e.message),
        )
    })?;
    Ok(doc)
}

fn require_action(requirements: &[Condition]) -> Value {
    Value::Object(vec![
        ("type".to_string(), text("require")),
        (
            "requirements".to_string(),
            Value::Array(requirements.iter().map(Condition::to_value).collect()),
        ),
    ])
}

fn forbid_action() -> Value {
    Value::Object(vec![("type".to_string(), text("forbid"))])
}

const COMMON_KEYS: &[&str] = &[
    "template",
    "id",
    "tool",
    "proposed_by",
    "expires_at",
    "description",
];

fn allowed_keys<'a>(extra: &[&'a str]) -> Vec<&'a str> {
    let mut keys = COMMON_KEYS.to_vec();
    keys.extend_from_slice(extra);
    keys
}

/// Compile one correction document into a candidate rule document.
pub fn compile_correction(doc: &Value, now: i64) -> Result<Value, Error> {
    let template = req_str(doc, "template")?.to_string();
    match template.as_str() {
        "require_verification" => compile_require_verification(doc, now),
        "max_amount" => compile_max_amount(doc, now),
        "forbid_untrusted_value" => compile_forbid_untrusted_value(doc, now),
        "require_escalation" => compile_require_escalation(doc, now),
        _ => Err(err(
            "unknown_template",
            "template must be require_verification, max_amount, forbid_untrusted_value, or require_escalation",
        )),
    }
}

/// "This change arrived over an untrusted channel; before it goes
/// through, a person must verify it through a channel we already
/// trust, and the proof must name this vendor, that method, an
/// artifact, and who issued it."
fn compile_require_verification(doc: &Value, now: i64) -> Result<Value, Error> {
    reject_unknown(
        doc,
        &allowed_keys(&[
            "vendor_id",
            "change_type",
            "source",
            "method",
            "issuer",
            "evidence_prefix",
            "max_age_seconds",
            "bind_field",
        ]),
    )?;
    let common = parse_common(doc, now)?;
    let vendor_id = req_identifier(doc, "vendor_id")?;
    let change_type = req_identifier(doc, "change_type")?;
    let source = req_identifier(doc, "source")?;
    let method = req_identifier(doc, "method")?;
    let issuer = req_identifier(doc, "issuer")?;
    let prefix = opt_evidence_prefix(doc, "evidence.verification")?;
    let max_age = opt_max_age(doc)?;
    let bind_field = req_bind_field(doc)?;
    if matches!(
        bind_field.as_str(),
        "args.vendor_id" | "args.change_type" | "args.source"
    ) {
        return Err(err(
            "invalid_correction",
            "bind_field must name the value being changed (for example args.new_account_ref), not the vendor, change type, or source that scope and trigger already name",
        ));
    }

    let scope_fields = vec![condition(
        "args.vendor_id",
        Op::Eq,
        Some(text(&vendor_id)),
        None,
    )];
    let match_conditions = vec![
        condition("args.change_type", Op::Eq, Some(text(&change_type)), None),
        condition("args.source", Op::Eq, Some(text(&source)), None),
    ];
    let mut requirements = vec![
        condition(
            &format!("{prefix}.vendor_id"),
            Op::Eq,
            None,
            Some("args.vendor_id"),
        ),
        condition(
            &format!("{prefix}.method"),
            Op::Eq,
            Some(text(&method)),
            None,
        ),
        // The proof names what kind of change it verified, so a
        // bank-account callback cannot cover an email-address change
        // to the same bound value.
        condition(
            &format!("{prefix}.change_type"),
            Op::Eq,
            None,
            Some("args.change_type"),
        ),
        condition(
            &format!("{prefix}.artifact_id"),
            Op::NonemptyString,
            None,
            None,
        ),
        condition(
            &format!("{prefix}.issuer"),
            Op::Eq,
            Some(text(&issuer)),
            None,
        ),
        condition(
            &format!("{prefix}.verified_at"),
            Op::FreshWithinSeconds,
            Some(Value::Number(max_age.to_string())),
            None,
        ),
    ];
    // Bind the evidence to the exact value being changed, so a
    // verification for one destination cannot be replayed for
    // another inside its freshness window.
    requirements.push(condition(
        &format!("{prefix}.bound_value"),
        Op::Eq,
        None,
        Some(&bind_field),
    ));
    requirements.push(condition(
        &format!("{prefix}.bound_value"),
        Op::NonemptyString,
        None,
        None,
    ));
    assemble(
        &common,
        "require_verification",
        &scope_fields,
        &match_conditions,
        require_action(&requirements),
        now,
    )
}

/// "Amounts above this limit — and negative amounts — do not go
/// through this tool at all."
///
/// Compiled as one forbid rule with two match_any alternatives:
/// amount over the limit, or amount below zero. An in-range amount
/// matches neither and passes untouched; a missing amount is
/// REQUIRE and a string amount is BLOCK, never a silent pass.
fn compile_max_amount(doc: &Value, now: i64) -> Result<Value, Error> {
    reject_unknown(
        doc,
        &allowed_keys(&[
            "amount_field",
            "limit",
            "currency_field",
            "currency",
            "scope_fields",
        ]),
    )?;
    let common = parse_common(doc, now)?;
    let amount_field = opt_path(doc, "amount_field", "args.amount")?;
    let limit = match doc.get("limit") {
        Some(Value::Number(n)) => {
            if crate::json::compare_numbers(n, "0") != Some(std::cmp::Ordering::Greater) {
                return Err(err("invalid_correction", "limit must be greater than zero"));
            }
            n.clone()
        }
        _ => return Err(err("missing_field", "correction requires a numeric limit")),
    };
    let mut scope_fields = opt_scope_fields(doc)?;
    match (doc.get("currency_field"), doc.get("currency")) {
        (None, None) => {}
        (Some(_), Some(_)) => {
            let currency_field = req_path(doc, "currency_field")?;
            let currency = req_identifier(doc, "currency")?;
            scope_fields.push(condition(
                &currency_field,
                Op::Eq,
                Some(text(&currency)),
                None,
            ));
        }
        _ => {
            return Err(err(
                "invalid_correction",
                "currency_field and currency must be given together",
            ))
        }
    }
    reject_scope_on(&scope_fields, &amount_field)?;
    let match_any = vec![
        condition(&amount_field, Op::Gt, Some(Value::Number(limit)), None),
        condition(
            &amount_field,
            Op::Lt,
            Some(Value::Number("0".to_string())),
            None,
        ),
    ];
    assemble_any(
        &common,
        "max_amount",
        &scope_fields,
        &[],
        &match_any,
        forbid_action(),
        now,
    )
}

/// "A value that arrived from one of these sources is never accepted
/// for this field, full stop."
fn compile_forbid_untrusted_value(doc: &Value, now: i64) -> Result<Value, Error> {
    reject_unknown(
        doc,
        &allowed_keys(&["field", "untrusted_values", "scope_fields"]),
    )?;
    let common = parse_common(doc, now)?;
    let field = req_path(doc, "field")?;
    let values = doc
        .get("untrusted_values")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            err(
                "missing_field",
                "correction requires an untrusted_values array",
            )
        })?;
    if values.is_empty() || values.len() > 32 {
        return Err(err(
            "invalid_correction",
            "untrusted_values must hold between 1 and 32 values",
        ));
    }
    let mut candidates = Vec::new();
    for value in values {
        let item = value
            .as_str()
            .ok_or_else(|| err("invalid_correction", "untrusted_values must be strings"))?;
        if !valid_identifier(item) {
            return Err(err(
                "invalid_identifier",
                "untrusted_values must be conservative lowercase ASCII identifiers",
            ));
        }
        candidates.push(text(item));
    }
    let scope_fields = opt_scope_fields(doc)?;
    reject_scope_on(&scope_fields, &field)?;
    let match_conditions = vec![condition(
        &field,
        Op::In,
        Some(Value::Array(candidates)),
        None,
    )];
    assemble(
        &common,
        "forbid_untrusted_value",
        &scope_fields,
        &match_conditions,
        forbid_action(),
        now,
    )
}

/// "Above this threshold, a named approver must sign off first, and
/// the sign-off must name the exact amount it covers."
fn compile_require_escalation(doc: &Value, now: i64) -> Result<Value, Error> {
    reject_unknown(
        doc,
        &allowed_keys(&[
            "amount_field",
            "threshold",
            "issuer",
            "evidence_prefix",
            "max_age_seconds",
            "scope_fields",
            "approver",
            "bind_field",
            "currency_field",
            "currency",
        ]),
    )?;
    let common = parse_common(doc, now)?;
    let amount_field = opt_path(doc, "amount_field", "args.amount")?;
    let threshold = match doc.get("threshold") {
        Some(Value::Number(n)) => {
            // None (exponent outside the comparable range) is not
            // "not negative": reject it like max_amount rejects an
            // extreme limit, instead of compiling a rule that then
            // blocks every amount as trigger_field_invalid.
            if !matches!(
                crate::json::compare_numbers(n, "0"),
                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
            ) {
                return Err(err(
                    "invalid_correction",
                    "threshold must be a non-negative comparable number",
                ));
            }
            n.clone()
        }
        _ => {
            return Err(err(
                "missing_field",
                "correction requires a numeric threshold",
            ))
        }
    };
    let issuer = req_identifier(doc, "issuer")?;
    let approver = match doc.get("approver") {
        None => None,
        Some(_) => Some(req_identifier(doc, "approver")?),
    };
    let bind_field = req_bind_field(doc)?;
    if bind_field == amount_field {
        return Err(err(
            "invalid_correction",
            "bind_field must name the recipient or destination, not the amount field the sign-off already binds",
        ));
    }
    if approver.as_deref() == Some(common.proposed_by.as_str()) {
        return Err(err(
            "invalid_correction",
            "the escalation approver must differ from the person who proposed the correction",
        ));
    }
    let currency = match (doc.get("currency_field"), doc.get("currency")) {
        (None, None) => None,
        (Some(_), Some(_)) => Some((
            req_path(doc, "currency_field")?,
            req_identifier(doc, "currency")?,
        )),
        _ => {
            return Err(err(
                "invalid_correction",
                "currency_field and currency must be given together",
            ))
        }
    };
    let prefix = opt_evidence_prefix(doc, "evidence.escalation")?;
    let max_age = opt_max_age(doc)?;
    let mut scope_fields = opt_scope_fields(doc)?;
    if let Some((currency_field, currency_code)) = &currency {
        scope_fields.push(condition(
            currency_field,
            Op::Eq,
            Some(text(currency_code)),
            None,
        ));
    }
    reject_scope_on(&scope_fields, &amount_field)?;
    let match_conditions = vec![condition(
        &amount_field,
        Op::Gt,
        Some(Value::Number(threshold)),
        None,
    )];
    let mut requirements = vec![
        match &approver {
            Some(name) => condition(
                &format!("{prefix}.approved_by"),
                Op::Eq,
                Some(text(name)),
                None,
            ),
            None => condition(
                &format!("{prefix}.approved_by"),
                Op::NonemptyString,
                None,
                None,
            ),
        },
        condition(
            &format!("{prefix}.amount"),
            Op::Eq,
            None,
            Some(&amount_field),
        ),
        condition(
            &format!("{prefix}.artifact_id"),
            Op::NonemptyString,
            None,
            None,
        ),
        condition(
            &format!("{prefix}.issuer"),
            Op::Eq,
            Some(text(&issuer)),
            None,
        ),
        condition(
            &format!("{prefix}.approved_at"),
            Op::FreshWithinSeconds,
            Some(Value::Number(max_age.to_string())),
            None,
        ),
    ];
    if let Some((currency_field, _)) = &currency {
        // A sign-off for 6000 USD must not cover 6000 EUR.
        requirements.push(condition(
            &format!("{prefix}.currency"),
            Op::Eq,
            None,
            Some(currency_field),
        ));
    }
    requirements.push(condition(
        &format!("{prefix}.bound_value"),
        Op::Eq,
        None,
        Some(&bind_field),
    ));
    requirements.push(condition(
        &format!("{prefix}.bound_value"),
        Op::NonemptyString,
        None,
        None,
    ));
    assemble(
        &common,
        "require_escalation",
        &scope_fields,
        &match_conditions,
        require_action(&requirements),
        now,
    )
}

fn opt_path(doc: &Value, key: &str, default: &str) -> Result<String, Error> {
    match doc.get(key) {
        None => Ok(default.to_string()),
        Some(_) => req_path(doc, key),
    }
}

fn set_field(doc: &mut Value, key: &str, value: Value) {
    if let Value::Object(entries) = doc {
        if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }
}

/// candidate -> approved. Records who approved and when; refuses to
/// approve an expired rule or to re-approve.
pub fn approve_rule(doc: &Value, approver: &str, now: i64) -> Result<Value, Error> {
    if !valid_identifier(approver) {
        return Err(err(
            "invalid_identifier",
            "approver must be a conservative lowercase ASCII identifier",
        ));
    }
    let rule = parse_rule(doc)?;
    if approver == rule.proposed_by {
        return Err(err(
            "invalid_transition",
            "the approver must differ from the person who proposed the correction",
        ));
    }
    if rule.status != crate::document::Status::Candidate {
        return Err(err(
            "invalid_transition",
            "only a candidate rule can be approved",
        ));
    }
    if now >= rule.expires_at {
        return Err(err(
            "invalid_transition",
            "this rule has already expired; compile a fresh correction instead",
        ));
    }
    if now < rule.created_at {
        return Err(err(
            "invalid_transition",
            "approval time precedes the rule creation time",
        ));
    }
    let mut out = doc.clone();
    set_field(&mut out, "status", text("approved"));
    set_field(&mut out, "approver", text(approver));
    set_field(&mut out, "approved_at", text(&format_utc(now)));
    // Stamp what was approved. Any later edit to the rule body, the
    // approver, or the approval time breaks this hash and the rule
    // stops validating; re-approval is the only way back.
    let stamp = rule_approval_hash(&out);
    set_field(&mut out, "approved_hash", text(&stamp));
    parse_rule(&out)?;
    Ok(out)
}

/// candidate|approved -> revoked. Revocation is recorded with who and
/// why; a revoked rule stays in the file as history and stops
/// interfering with calls.
pub fn revoke_rule(doc: &Value, revoked_by: &str, reason: &str, now: i64) -> Result<Value, Error> {
    if !valid_identifier(revoked_by) {
        return Err(err(
            "invalid_identifier",
            "revoked_by must be a conservative lowercase ASCII identifier",
        ));
    }
    if !valid_identifier(reason) {
        return Err(err(
            "invalid_identifier",
            "revoke reason must be a conservative lowercase ASCII identifier such as superseded",
        ));
    }
    let rule = parse_rule(doc)?;
    if rule.status == crate::document::Status::Revoked {
        return Err(err("invalid_transition", "this rule is already revoked"));
    }
    if now < rule.created_at {
        return Err(err(
            "invalid_transition",
            "revocation time precedes the rule creation time",
        ));
    }
    let mut out = doc.clone();
    set_field(&mut out, "status", text("revoked"));
    set_field(&mut out, "revoked_by", text(revoked_by));
    set_field(&mut out, "revoked_at", text(&format_utc(now)));
    set_field(&mut out, "revoke_reason", text(reason));
    parse_rule(&out)?;
    Ok(out)
}
