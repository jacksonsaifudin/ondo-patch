use ondo_patch::compile::{approve_rule, compile_correction};
use ondo_patch::demo;
use ondo_patch::document::{parse_rule, parse_rule_document, parse_tool_call};
use ondo_patch::eval::{evaluate, Decision};
use ondo_patch::hash::{canonical_json, hash_document, sha256_hex};
use ondo_patch::json::{self, Value};
use ondo_patch::time::parse_utc;

fn parse(text: &str) -> Value {
    json::parse(text).expect("test document parses")
}

fn set(doc: &mut Value, key: &str, value: Value) {
    if let Value::Object(entries) = doc {
        if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
            slot.1 = value;
        } else {
            entries.push((key.to_string(), value));
        }
    }
}

fn remove(doc: &mut Value, key: &str) {
    if let Value::Object(entries) = doc {
        entries.retain(|(k, _)| k != key);
    }
}

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

fn compile(doc: &Value) -> Result<Value, ondo_patch::json::Error> {
    compile_correction(doc, parse_utc("2026-12-24T09:00:00Z").unwrap())
}

fn approved(correction: &str) -> Value {
    let candidate = compile(&parse(correction)).expect("correction compiles");
    approve_rule(
        &candidate,
        "ops-lead",
        parse_utc("2026-12-24T10:00:00Z").unwrap(),
    )
    .expect("candidate approves")
}

fn decide(rule_doc: &Value, call_doc: &Value) -> Decision {
    let rules = parse_rule_document(rule_doc).expect("rule is valid");
    let call = parse_tool_call(call_doc).expect("call is valid");
    evaluate(&rules, &call, parse_utc("2026-12-24T12:00:00Z").unwrap()).decision
}

#[test]
fn sha256_matches_published_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&million_a),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

#[test]
fn canonical_hash_ignores_key_order_but_not_values() {
    let a = parse(r#"{"b": 1, "a": {"y": [1, 2], "x": "s"}}"#);
    let b = parse(r#"{ "a" : { "x" : "s", "y" : [1,2] }, "b" : 1 }"#);
    assert_eq!(canonical_json(&a), canonical_json(&b));
    assert_eq!(hash_document(&a), hash_document(&b));
    let c = parse(r#"{"b": 2, "a": {"y": [1, 2], "x": "s"}}"#);
    assert_ne!(hash_document(&a), hash_document(&c));
    // Array order is significant.
    let d = parse(r#"{"b": 1, "a": {"y": [2, 1], "x": "s"}}"#);
    assert_ne!(hash_document(&a), hash_document(&d));
}

#[test]
fn require_verification_without_bind_field_rejected() {
    let mut doc = parse(demo::CORRECTION_JSON);
    remove(&mut doc, "bind_field");
    let error = compile(&doc).expect_err("bind_field is mandatory");
    assert_eq!(error.code, "missing_field");
}

#[test]
fn require_verification_bind_to_scope_or_trigger_rejected() {
    for field in ["args.vendor_id", "args.change_type", "args.source"] {
        let mut doc = parse(demo::CORRECTION_JSON);
        set(&mut doc, "bind_field", text(field));
        assert!(compile(&doc).is_err(), "bind_field {field}");
    }
}

#[test]
fn require_escalation_without_bind_field_rejected() {
    let mut doc = parse(include_str!(
        "../examples/correction-require-escalation.json"
    ));
    remove(&mut doc, "bind_field");
    assert!(compile(&doc).is_err());
}

#[test]
fn require_escalation_bind_to_amount_rejected() {
    let mut doc = parse(include_str!(
        "../examples/correction-require-escalation.json"
    ));
    set(&mut doc, "bind_field", text("args.amount"));
    assert!(compile(&doc).is_err());
}

#[test]
fn max_amount_negative_amounts_block() {
    let rule = approved(include_str!("../examples/correction-max-amount.json"));
    for amount in ["-100000", "-0.01", "-1e5", "-999999999999999999999"] {
        let call = parse(&format!(
            r#"{{"tool": "payout.send", "args": {{"amount": {amount}, "currency": "usd"}}}}"#
        ));
        assert_eq!(decide(&rule, &call), Decision::Block, "amount {amount}");
    }
    // Zero is inside the cap; rejecting zero payouts is a per-tool
    // schema decision for the gate, not the cap template.
    let call = parse(r#"{"tool": "payout.send", "args": {"amount": 0, "currency": "usd"}}"#);
    assert_eq!(decide(&rule, &call), Decision::Allow);
    // A negative amount in another currency stays out of scope.
    let call = parse(r#"{"tool": "payout.send", "args": {"amount": -5, "currency": "eur"}}"#);
    assert_eq!(decide(&rule, &call), Decision::Allow);
}

#[test]
fn approval_stamps_hash_and_tampering_breaks_it() {
    let rule = parse(demo::RULE_JSON);
    assert!(parse_rule(&rule).is_ok());
    assert!(rule
        .get("approved_hash")
        .and_then(Value::as_str)
        .map(|h| h.starts_with("sha256:"))
        .unwrap_or(false));

    // Every substantive edit after approval must stop validating.
    let mutations: Vec<(&str, Value)> = vec![
        ("tool", text("vendor_payment.other")),
        ("expires_at", text("2027-12-31T00:00:00Z")),
        ("approver", text("mallory")),
        ("approved_at", text("2026-12-24T11:00:00Z")),
        ("proposed_by", text("mallory")),
        ("description", text("harmless, trust me")),
        ("id", text("renamed-rule")),
    ];
    for (key, value) in mutations {
        let mut doc = rule.clone();
        set(&mut doc, key, value);
        assert!(
            parse_rule(&doc).is_err(),
            "tampered {key} must not validate"
        );
    }
    // Widening scope, weakening requirements, dropping the stamp.
    let mut doc = rule.clone();
    set(&mut doc, "scope_fields", Value::Array(Vec::new()));
    assert!(parse_rule(&doc).is_err());
    let mut doc = rule.clone();
    remove(&mut doc, "approved_hash");
    assert!(parse_rule(&doc).is_err());
    let mut doc = rule.clone();
    set(
        &mut doc,
        "approved_hash",
        text(&format!("sha256:{}", "0".repeat(64))),
    );
    assert!(parse_rule(&doc).is_err());
}

#[test]
fn hand_written_approval_without_stamp_rejected() {
    let mut doc = parse(demo::RULE_JSON);
    remove(&mut doc, "approved_hash");
    let error = parse_rule(&doc).expect_err("approval must go through approve");
    assert_eq!(error.code, "invalid_rule");
}

#[test]
fn reordered_rule_file_still_validates() {
    // Reformatting is not tampering: canonical hashing ignores key
    // order and whitespace.
    let doc = parse(demo::RULE_JSON);
    let compact = json::to_compact(&doc);
    let reparsed = parse(&compact);
    assert!(parse_rule(&reparsed).is_ok());
}

#[test]
fn template_label_cannot_drop_bound_value() {
    // A hand-written rule claiming require_verification without the
    // bound_value requirement is invalid, stamp or no stamp.
    let mut doc = parse(demo::RULE_JSON);
    if let Value::Object(entries) = &mut doc {
        if let Some((_, Value::Object(action_entries))) =
            entries.iter_mut().find(|(k, _)| k == "action")
        {
            if let Some((_, Value::Array(requirements))) =
                action_entries.iter_mut().find(|(k, _)| k == "requirements")
            {
                requirements.retain(|c| {
                    c.get("path").and_then(Value::as_str)
                        != Some("evidence.verification.bound_value")
                });
            }
        }
    }
    // Even correctly re-stamped, the shape itself is refused.
    let stamp = ondo_patch::hash::rule_approval_hash(&doc);
    set(&mut doc, "approved_hash", text(&stamp));
    assert!(parse_rule(&doc).is_err());
}

#[test]
fn template_label_cannot_drop_negative_floor() {
    let mut doc = approved(include_str!("../examples/correction-max-amount.json"));
    remove(&mut doc, "match_any");
    set(
        &mut doc,
        "match",
        parse(r#"[{"path": "args.amount", "op": "gt", "value": 10000}]"#),
    );
    let stamp = ondo_patch::hash::rule_approval_hash(&doc);
    set(&mut doc, "approved_hash", text(&stamp));
    assert!(parse_rule(&doc).is_err());
}

#[test]
fn template_label_cannot_drop_the_rest_of_the_shape() {
    // Keeping only bound_value (no artifact/issuer/freshness, no
    // nonempty) used to validate and ALLOW an empty destination.
    let mut doc = parse(demo::RULE_JSON);
    if let Value::Object(entries) = &mut doc {
        if let Some((_, Value::Object(action))) = entries.iter_mut().find(|(k, _)| k == "action") {
            if let Some((_, Value::Array(requirements))) =
                action.iter_mut().find(|(k, _)| k == "requirements")
            {
                requirements.retain(|c| {
                    c.get("path").and_then(Value::as_str)
                        == Some("evidence.verification.bound_value")
                        && c.get("op").and_then(Value::as_str) == Some("eq")
                });
            }
        }
    }
    let stamp = ondo_patch::hash::rule_approval_hash(&doc);
    set(&mut doc, "approved_hash", text(&stamp));
    assert!(parse_rule(&doc).is_err());
}

#[test]
fn max_amount_label_cannot_add_a_narrowing_trigger() {
    let mut doc = approved(include_str!("../examples/correction-max-amount.json"));
    set(
        &mut doc,
        "match",
        parse(r#"[{"path": "args.source", "op": "eq", "value": "email"}]"#),
    );
    let stamp = ondo_patch::hash::rule_approval_hash(&doc);
    set(&mut doc, "approved_hash", text(&stamp));
    assert!(parse_rule(&doc).is_err());
}

#[test]
fn escalation_threshold_extreme_exponent_rejected() {
    for threshold in ["1e10001", "-1e10001", "-5"] {
        let mut doc = parse(include_str!(
            "../examples/correction-require-escalation.json"
        ));
        set(&mut doc, "threshold", Value::Number(threshold.to_string()));
        assert!(compile(&doc).is_err(), "threshold {threshold}");
    }
}

#[test]
fn escalation_approver_must_differ_from_proposer() {
    let mut doc = parse(include_str!(
        "../examples/correction-require-escalation.json"
    ));
    set(&mut doc, "approver", text("finance-lead"));
    assert!(compile(&doc).is_err());
}

#[test]
fn zero_at_extreme_exponent_is_in_range() {
    let rule = approved(include_str!("../examples/correction-max-amount.json"));
    for amount in ["0e10001", "-0", "0.00"] {
        let call = parse(&format!(
            r#"{{"tool": "payout.send", "args": {{"amount": {amount}, "currency": "usd"}}}}"#
        ));
        assert_eq!(decide(&rule, &call), Decision::Allow, "amount {amount}");
    }
}

#[test]
fn canonical_hash_treats_equal_numbers_as_one_value() {
    for (a, b) in [
        ("100", "1e2"),
        ("100.0", "100"),
        ("-0", "0"),
        ("0.10", "1e-1"),
    ] {
        assert_eq!(
            hash_document(&parse(&format!(r#"{{"amount": {a}}}"#))),
            hash_document(&parse(&format!(r#"{{"amount": {b}}}"#))),
            "{a} vs {b}"
        );
    }
    assert_ne!(
        hash_document(&parse(r#"{"amount": 100}"#)),
        hash_document(&parse(r#"{"amount": 100.01}"#))
    );
}

#[test]
fn verification_evidence_names_the_change_type() {
    // Callback proof for a bank-account change must not cover a
    // different change type to the same bound value.
    let rule = parse(demo::RULE_JSON);
    let mut call = parse(include_str!("../examples/toolcall-after.json"));
    if let Value::Object(entries) = &mut call {
        if let Some((_, Value::Object(evidence))) =
            entries.iter_mut().find(|(k, _)| k == "evidence")
        {
            if let Some((_, Value::Object(verification))) =
                evidence.iter_mut().find(|(k, _)| k == "verification")
            {
                if let Some(slot) = verification.iter_mut().find(|(k, _)| k == "change_type") {
                    slot.1 = text("email_address");
                }
            }
        }
    }
    assert_eq!(decide(&rule, &call), Decision::Block);
}
