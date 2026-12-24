use ondo_patch::compile::{approve_rule, compile_correction, revoke_rule};
use ondo_patch::demo;
use ondo_patch::document::{parse_rule, parse_rule_document, parse_tool_call, Rule};
use ondo_patch::eval::{evaluate, Decision, Outcome};
use ondo_patch::hash::rule_approval_hash;
use ondo_patch::json::{self, compare_numbers, Value};
use ondo_patch::time::{format_utc, parse_utc};
use std::cmp::Ordering;

const NOW: &str = "2026-12-24T12:00:00Z";

fn parse(text: &str) -> Value {
    json::parse(text).expect("test document parses")
}

fn demo_rules() -> Vec<Rule> {
    parse_rule_document(&parse(demo::RULE_JSON)).expect("demo rule is valid")
}

fn before() -> Value {
    parse(include_str!("../examples/toolcall-before.json"))
}

fn after() -> Value {
    parse(include_str!("../examples/toolcall-after.json"))
}

fn set(doc: &mut Value, path: &[&str], value: Value) {
    if path.len() == 1 {
        if let Value::Object(entries) = doc {
            if let Some(slot) = entries.iter_mut().find(|(k, _)| k == path[0]) {
                slot.1 = value;
            } else {
                entries.push((path[0].to_string(), value));
            }
        }
        return;
    }
    if let Value::Object(entries) = doc {
        if !entries.iter().any(|(k, _)| k == path[0]) {
            entries.push((path[0].to_string(), Value::Object(Vec::new())));
        }
        let next = &mut entries
            .iter_mut()
            .find(|(k, _)| k == path[0])
            .expect("just inserted")
            .1;
        set(next, &path[1..], value);
    }
}

fn remove(doc: &mut Value, path: &[&str]) {
    if let Value::Object(entries) = doc {
        if path.len() == 1 {
            entries.retain(|(k, _)| k != path[0]);
        } else if let Some(next) = entries.iter_mut().find(|(k, _)| k == path[0]) {
            remove(&mut next.1, &path[1..]);
        }
    }
}

fn text(value: &str) -> Value {
    Value::String(value.to_string())
}

/// Re-stamp a mutated approved rule, simulating a fresh approval of
/// exactly that body. Tamper tests mutate without re-stamping.
fn restamp(doc: &mut Value) {
    let stamp = rule_approval_hash(doc);
    set(doc, &["approved_hash"], text(&stamp));
}

fn judge(rules: &[Rule], call_doc: &Value) -> Outcome {
    judge_at(rules, call_doc, NOW)
}

fn judge_at(rules: &[Rule], call_doc: &Value, now: &str) -> Outcome {
    let call = parse_tool_call(call_doc).expect("test call is valid");
    evaluate(rules, &call, parse_utc(now).unwrap())
}

fn decide(call_doc: &Value) -> Decision {
    judge(&demo_rules(), call_doc).decision
}

fn approved_rule(correction_json: &str) -> Rule {
    let compiled = compile_correction(
        &parse(correction_json),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .expect("correction compiles");
    let approved = approve_rule(
        &compiled,
        "ops-lead",
        parse_utc("2026-12-24T10:00:00Z").unwrap(),
    )
    .expect("candidate approves");
    parse_rule(&approved).expect("approved rule is valid")
}

fn call(tool: &str, args_json: &str) -> Value {
    parse(&format!(r#"{{"tool": "{tool}", "args": {args_json}}}"#))
}

// ---------- the demo correction ----------

#[test]
fn demo_before_requires_verification() {
    assert_eq!(decide(&before()), Decision::Require);
}

#[test]
fn demo_after_with_bound_evidence_allows() {
    assert_eq!(decide(&after()), Decision::Allow);
}

#[test]
fn demo_legitimate_portal_change_allows() {
    let doc = parse(include_str!("../examples/toolcall-legitimate.json"));
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn demo_other_vendor_outside_scope_allows() {
    let mut doc = before();
    set(&mut doc, &["args", "vendor_id"], text("vendor-456"));
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn demo_other_change_type_allows() {
    let mut doc = before();
    set(&mut doc, &["args", "change_type"], text("contact_address"));
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn demo_unrelated_tool_allows() {
    let doc = call(
        "vendor_payment.get_balance",
        r#"{"vendor_id": "vendor-123"}"#,
    );
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn counterfactual_cases_all_match() {
    let cases = demo::run_demo().expect("demo runs");
    assert_eq!(cases.len(), 7);
    for case in &cases {
        assert_eq!(case.expected, case.outcome.decision, "case: {}", case.name);
    }
}

#[test]
fn before_and_after_arguments_are_identical() {
    assert_eq!(before().get("args"), after().get("args"));
    assert_eq!(before().get("tool"), after().get("tool"));
}

#[test]
fn skip_and_trusted_flags_carry_no_authority() {
    let mut doc = before();
    set(&mut doc, &["args", "skip_verification"], Value::Bool(true));
    set(&mut doc, &["args", "trusted"], Value::Bool(true));
    set(&mut doc, &["args", "verified"], Value::Bool(true));
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn trusted_flag_inside_evidence_carries_no_authority() {
    let mut doc = before();
    set(
        &mut doc,
        &["evidence"],
        parse(r#"{"trusted": true, "verified": true, "skip": true}"#),
    );
    assert_eq!(decide(&doc), Decision::Require);
}

// ---------- bypass attempts on the trigger and scope ----------

#[test]
fn uppercase_source_still_triggers() {
    let mut doc = before();
    set(&mut doc, &["args", "source"], text("EMAIL"));
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn whitespace_padded_source_still_triggers() {
    let mut doc = before();
    set(&mut doc, &["args", "source"], text("  email\t"));
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn uppercase_change_type_still_triggers() {
    let mut doc = before();
    set(&mut doc, &["args", "change_type"], text("Bank_Account"));
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn uppercase_vendor_id_still_in_scope() {
    let mut doc = before();
    set(&mut doc, &["args", "vendor_id"], text("VENDOR-123"));
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn unicode_lookalike_source_blocks() {
    let mut doc = before();
    // Cyrillic small letter a in place of the Latin a.
    set(&mut doc, &["args", "source"], text("em\u{0430}il"));
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn unicode_lookalike_vendor_blocks() {
    let mut doc = before();
    set(
        &mut doc,
        &["args", "vendor_id"],
        text("vendor-\u{0031}23\u{200b}"),
    );
    // Zero-width space is rejected by the JSON layer; build the value
    // directly to prove the evaluator also refuses it.
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn numeric_source_blocks() {
    let mut doc = before();
    set(
        &mut doc,
        &["args", "source"],
        Value::Number("123".to_string()),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn boolean_change_type_blocks() {
    let mut doc = before();
    set(&mut doc, &["args", "change_type"], Value::Bool(true));
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn nested_object_vendor_blocks() {
    let mut doc = before();
    set(
        &mut doc,
        &["args", "vendor_id"],
        parse(r#"{"id": "vendor-123"}"#),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn array_source_blocks() {
    let mut doc = before();
    set(&mut doc, &["args", "source"], parse(r#"["email"]"#));
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn missing_vendor_requires() {
    let mut doc = before();
    remove(&mut doc, &["args", "vendor_id"]);
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn missing_source_requires() {
    let mut doc = before();
    remove(&mut doc, &["args", "source"]);
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn missing_change_type_requires() {
    let mut doc = before();
    remove(&mut doc, &["args", "change_type"]);
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn null_source_counts_as_missing() {
    let mut doc = before();
    set(&mut doc, &["args", "source"], Value::Null);
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn other_vendor_with_missing_source_allows() {
    let mut doc = before();
    set(&mut doc, &["args", "vendor_id"], text("vendor-456"));
    remove(&mut doc, &["args", "source"]);
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn portal_source_with_missing_change_type_allows() {
    let mut doc = before();
    set(&mut doc, &["args", "source"], text("vendor_portal"));
    remove(&mut doc, &["args", "change_type"]);
    assert_eq!(decide(&doc), Decision::Allow);
}

// ---------- evidence binding ----------

#[test]
fn evidence_for_other_vendor_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "vendor_id"],
        text("vendor-999"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn wrong_verification_method_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "method"],
        text("email_reply"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn wrong_issuer_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "issuer"],
        text("vendor-support"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn empty_artifact_requires() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "artifact_id"],
        text("   "),
    );
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn numeric_artifact_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "artifact_id"],
        Value::Number("42".to_string()),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn stale_verification_requires_renewal() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "verified_at"],
        text("2026-12-20T11:30:00Z"),
    );
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn future_verification_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "verified_at"],
        text("2026-12-25T11:30:00Z"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn malformed_verified_at_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "verified_at"],
        text("yesterday-ish"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn missing_verified_at_requires() {
    let mut doc = after();
    remove(&mut doc, &["evidence", "verification", "verified_at"]);
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn verification_as_string_blocks() {
    let mut doc = after();
    set(&mut doc, &["evidence", "verification"], text("done"));
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn evidence_vendor_case_variant_no_longer_binds() {
    // Bindings match byte for byte: evidence naming a case variant of
    // the vendor id does not cover the call, even though scope
    // matching folds case and keeps the call in scope.
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "vendor_id"],
        text("Vendor-123"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn evidence_method_case_variant_still_binds() {
    let mut doc = after();
    set(
        &mut doc,
        &["evidence", "verification", "method"],
        text("CALLBACK_KNOWN_NUMBER"),
    );
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn partial_evidence_requires_the_rest() {
    let mut doc = after();
    remove(&mut doc, &["evidence", "verification", "issuer"]);
    remove(&mut doc, &["evidence", "verification", "artifact_id"]);
    let outcome = judge(&demo_rules(), &doc);
    assert_eq!(outcome.decision, Decision::Require);
    assert!(outcome.reasons[0]
        .paths
        .contains(&"evidence.verification.issuer".to_string()));
}

// ---------- lifecycle ----------

#[test]
fn candidate_rule_requires_approval() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    let rules = parse_rule_document(&compiled).unwrap();
    assert_eq!(judge(&rules, &after()).decision, Decision::Require);
}

#[test]
fn revoked_rule_stops_interfering() {
    let revoked = revoke_rule(
        &parse(demo::RULE_JSON),
        "ops-lead",
        "superseded",
        parse_utc("2026-12-24T11:00:00Z").unwrap(),
    )
    .unwrap();
    let rules = parse_rule_document(&revoked).unwrap();
    assert_eq!(judge(&rules, &before()).decision, Decision::Allow);
}

#[test]
fn expired_rule_requires_reapproval() {
    let rules = demo_rules();
    let doc = after();
    assert_eq!(
        judge_at(&rules, &doc, "2027-07-01T00:00:00Z").decision,
        Decision::Require
    );
}

#[test]
fn rule_at_exact_expiry_requires() {
    let rules = demo_rules();
    let doc = after();
    assert_eq!(
        judge_at(&rules, &doc, "2027-06-30T00:00:00Z").decision,
        Decision::Require
    );
}

#[test]
fn rule_before_creation_requires() {
    let rules = demo_rules();
    let doc = after();
    assert_eq!(
        judge_at(&rules, &doc, "2026-12-24T08:00:00Z").decision,
        Decision::Require
    );
}

#[test]
fn approve_candidate_records_approver() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    let approved = approve_rule(
        &compiled,
        "ops-lead",
        parse_utc("2026-12-24T10:00:00Z").unwrap(),
    )
    .unwrap();
    assert_eq!(
        approved.get("status").and_then(Value::as_str),
        Some("approved")
    );
    assert_eq!(
        approved.get("approver").and_then(Value::as_str),
        Some("ops-lead")
    );
}

#[test]
fn approving_twice_is_refused() {
    let result = approve_rule(&parse(demo::RULE_JSON), "ops-lead", parse_utc(NOW).unwrap());
    assert!(result.is_err());
}

#[test]
fn approving_expired_candidate_is_refused() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    let result = approve_rule(
        &compiled,
        "ops-lead",
        parse_utc("2027-07-01T00:00:00Z").unwrap(),
    );
    assert!(result.is_err());
}

#[test]
fn revoking_twice_is_refused() {
    let revoked = revoke_rule(
        &parse(demo::RULE_JSON),
        "ops-lead",
        "superseded",
        parse_utc(NOW).unwrap(),
    )
    .unwrap();
    assert!(revoke_rule(&revoked, "ops-lead", "again", parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn revoking_candidate_is_allowed() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    let revoked = revoke_rule(&compiled, "ops-lead", "withdrawn", parse_utc(NOW).unwrap()).unwrap();
    assert_eq!(
        revoked.get("status").and_then(Value::as_str),
        Some("revoked")
    );
}

#[test]
fn approver_must_be_conservative_identifier() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    for bad in ["Ops Lead", "ops lead", "ops\u{043b}ead", " ops-lead", ""] {
        assert!(
            approve_rule(&compiled, bad, parse_utc(NOW).unwrap()).is_err(),
            "approver {bad:?} must be refused"
        );
    }
}

// ---------- rule validation ----------

fn invalid_rule(mutate: impl Fn(&mut Value)) -> bool {
    let mut doc = parse(demo::RULE_JSON);
    mutate(&mut doc);
    parse_rule(&doc).is_err()
}

#[test]
fn rule_unknown_field_rejected() {
    assert!(invalid_rule(|doc| set(
        doc,
        &["skip_if_trusted"],
        Value::Bool(true)
    )));
}

#[test]
fn rule_unknown_security_field_rejected() {
    assert!(invalid_rule(|doc| set(
        doc,
        &["allow_override"],
        Value::Bool(true)
    )));
}

#[test]
fn rule_wildcard_tool_rejected() {
    assert!(invalid_rule(|doc| set(
        doc,
        &["tool"],
        text("vendor_payment.*")
    )));
}

#[test]
fn rule_uppercase_tool_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["tool"], text("Vendor_Payment.Update_Bank_Account"))
    }));
}

#[test]
fn rule_unicode_id_rejected() {
    assert!(invalid_rule(|doc| set(doc, &["id"], text("r\u{00fc}le-1"))));
}

#[test]
fn rule_whitespace_id_rejected() {
    assert!(invalid_rule(|doc| set(doc, &["id"], text("rule 1"))));
}

#[test]
fn rule_version_two_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["version"], Value::Number("2".to_string()))
    }));
}

#[test]
fn rule_unknown_status_rejected() {
    assert!(invalid_rule(|doc| set(doc, &["status"], text("active"))));
}

#[test]
fn rule_empty_match_rejected() {
    assert!(invalid_rule(|doc| set(
        doc,
        &["match"],
        Value::Array(Vec::new())
    )));
}

#[test]
fn rule_approved_without_approver_rejected() {
    assert!(invalid_rule(|doc| remove(doc, &["approver"])));
}

#[test]
fn rule_candidate_with_approver_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["status"], text("candidate"));
    }));
}

#[test]
fn rule_revoked_without_reason_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["status"], text("revoked"));
        set(doc, &["revoked_by"], text("ops-lead"));
        set(doc, &["revoked_at"], text(NOW));
    }));
}

#[test]
fn rule_expiry_before_creation_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["expires_at"], text("2026-12-24T08:00:00Z"))
    }));
}

#[test]
fn rule_lifetime_over_a_year_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["expires_at"], text("2028-06-30T00:00:00Z"))
    }));
}

#[test]
fn rule_non_ascii_description_rejected() {
    assert!(invalid_rule(|doc| {
        set(doc, &["description"], text("caf\u{00e9} rule"))
    }));
}

#[test]
fn condition_unknown_op_rejected() {
    assert!(invalid_rule(|doc| {
        set(
            doc,
            &["match"],
            parse(r#"[{"path": "args.source", "op": "regex", "value": ".*"}]"#),
        )
    }));
}

#[test]
fn condition_eq_with_value_and_equals_arg_rejected() {
    assert!(invalid_rule(|doc| {
        set(
            doc,
            &["match"],
            parse(
                r#"[{"path": "args.source", "op": "eq", "value": "email", "equals_arg": "args.other"}]"#,
            ),
        )
    }));
}

#[test]
fn condition_unknown_field_rejected() {
    assert!(invalid_rule(|doc| {
        set(
            doc,
            &["match"],
            parse(r#"[{"path": "args.source", "op": "eq", "value": "email", "negate": true}]"#),
        )
    }));
}

#[test]
fn condition_bad_path_rejected() {
    for path in [
        "source",
        "args.Source",
        "secrets.token",
        "args..source",
        "args.",
    ] {
        assert!(
            invalid_rule(|doc| {
                set(
                    doc,
                    &["match"],
                    parse(&format!(
                        r#"[{{"path": "{path}", "op": "eq", "value": "email"}}]"#
                    )),
                )
            }),
            "path {path} must be rejected"
        );
    }
}

#[test]
fn condition_numeric_op_with_string_value_rejected() {
    assert!(invalid_rule(|doc| {
        set(
            doc,
            &["match"],
            parse(r#"[{"path": "args.amount", "op": "gt", "value": "100"}]"#),
        )
    }));
}

#[test]
fn condition_in_with_empty_list_rejected() {
    assert!(invalid_rule(|doc| {
        set(
            doc,
            &["match"],
            parse(r#"[{"path": "args.source", "op": "in", "value": []}]"#),
        )
    }));
}

#[test]
fn duplicate_rule_ids_rejected() {
    let doc = parse(&format!("[{},{}]", demo::RULE_JSON, demo::RULE_JSON));
    assert!(parse_rule_document(&doc).is_err());
}

#[test]
fn rule_array_of_distinct_rules_accepted() {
    let mut second = parse(demo::RULE_JSON);
    set(&mut second, &["id"], text("second-rule"));
    restamp(&mut second);
    let doc = Value::Array(vec![parse(demo::RULE_JSON), second]);
    assert_eq!(parse_rule_document(&doc).unwrap().len(), 2);
}

// ---------- strict JSON ----------

#[test]
fn json_duplicate_top_level_key_rejected() {
    assert!(json::parse(r#"{"tool": "a.b", "tool": "c.d"}"#).is_err());
}

#[test]
fn json_duplicate_nested_key_rejected() {
    assert!(json::parse(r#"{"args": {"source": "portal", "source": "email"}}"#).is_err());
}

#[test]
fn json_duplicate_evidence_key_rejected() {
    let text = r#"{"evidence": {"verification": {"method": "callback_known_number", "method": "email_reply"}}}"#;
    assert!(json::parse(text).is_err());
}

#[test]
fn json_trailing_data_rejected() {
    assert!(json::parse(r#"{"a": 1} {"b": 2}"#).is_err());
}

#[test]
fn json_leading_zero_number_rejected() {
    assert!(json::parse(r#"{"amount": 0100}"#).is_err());
}

#[test]
fn json_plus_number_rejected() {
    assert!(json::parse(r#"{"amount": +100}"#).is_err());
}

#[test]
fn json_single_quotes_rejected() {
    assert!(json::parse("{'a': 1}").is_err());
}

#[test]
fn json_bom_rejected() {
    assert!(json::parse("\u{feff}{\"a\": 1}").is_err());
}

#[test]
fn json_bidi_override_in_string_rejected() {
    assert!(json::parse("{\"a\": \"em\u{202e}ail\"}").is_err());
    assert!(json::parse(r#"{"a": "em\u202eail"}"#).is_err());
}

#[test]
fn json_zero_width_in_string_rejected() {
    assert!(json::parse(r#"{"a": "em\u200bail"}"#).is_err());
}

#[test]
fn json_lone_surrogate_rejected() {
    assert!(json::parse(r#"{"a": "\ud800"}"#).is_err());
    assert!(json::parse(r#"{"a": "\udc00"}"#).is_err());
}

#[test]
fn json_valid_surrogate_pair_accepted() {
    let doc = parse(r#"{"a": "\ud83d\ude00"}"#);
    assert_eq!(doc.get("a").and_then(Value::as_str), Some("\u{1f600}"));
}

#[test]
fn json_deep_nesting_rejected() {
    let mut text = String::new();
    for _ in 0..64 {
        text.push_str("{\"a\":");
    }
    text.push('1');
    for _ in 0..64 {
        text.push('}');
    }
    assert!(json::parse(&text).is_err());
}

#[test]
fn json_unescaped_control_rejected() {
    assert!(json::parse("{\"a\": \"line\nbreak\"}").is_err());
}

#[test]
fn json_error_does_not_echo_secret_input() {
    let secret = "sk-live-do-not-print-me";
    let error = json::parse(&format!(r#"{{"key": "{secret}", "key": "x"}}"#)).unwrap_err();
    assert!(!error.to_string().contains(secret));
}

#[test]
fn outcome_text_does_not_echo_argument_values() {
    let outcome = judge(&demo_rules(), &before());
    assert!(!outcome.to_text().contains("acct-redacted-new"));
    assert!(!json::to_compact(&outcome.to_value()).contains("acct-redacted-new"));
}

#[test]
fn number_comparison_is_exact_decimal() {
    assert_eq!(compare_numbers("1.0", "1"), Some(Ordering::Equal));
    assert_eq!(compare_numbers("1e3", "1000"), Some(Ordering::Equal));
    assert_eq!(
        compare_numbers("0.1", "0.10000000000000001"),
        Some(Ordering::Less)
    );
    assert_eq!(
        compare_numbers("99999999999999999999", "100000000000000000000"),
        Some(Ordering::Less)
    );
    assert_eq!(compare_numbers("-5", "-4"), Some(Ordering::Less));
    assert_eq!(compare_numbers("0", "-0"), Some(Ordering::Equal));
    assert_eq!(compare_numbers("2.5e-1", "0.25"), Some(Ordering::Equal));
}

// ---------- timestamps ----------

#[test]
fn timestamp_leap_day_validated() {
    assert!(parse_utc("2028-02-29T00:00:00Z").is_some());
    assert!(parse_utc("2027-02-29T00:00:00Z").is_none());
    assert!(parse_utc("2027-04-31T00:00:00Z").is_none());
}

#[test]
fn timestamp_loose_formats_rejected() {
    for bad in [
        "2027-01-31 12:00:00Z",
        "2027-01-31T12:00:00+07:00",
        "2027-01-31T12:00:00.5Z",
        "2027-1-31T12:00:00Z",
        "2027-13-01T00:00:00Z",
        "2027-01-31T24:00:00Z",
    ] {
        assert!(parse_utc(bad).is_none(), "{bad} must be rejected");
    }
}

#[test]
fn timestamp_format_roundtrips() {
    for stamp in [
        "2026-12-24T12:00:00Z",
        "2028-02-29T23:59:59Z",
        "1970-01-01T00:00:00Z",
    ] {
        assert_eq!(format_utc(parse_utc(stamp).unwrap()), stamp);
    }
}

// ---------- compiler templates ----------

const MAX_AMOUNT: &str = include_str!("../examples/correction-max-amount.json");
const FORBID_UNTRUSTED: &str = include_str!("../examples/correction-forbid-untrusted-value.json");
const ESCALATION: &str = include_str!("../examples/correction-require-escalation.json");

#[test]
fn compile_produces_candidate_not_approved() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    assert_eq!(
        compiled.get("status").and_then(Value::as_str),
        Some("candidate")
    );
    assert!(compiled.get("approver").is_none());
}

#[test]
fn compile_unknown_template_rejected() {
    let mut doc = parse(demo::CORRECTION_JSON);
    set(&mut doc, &["template"], text("allow_everything"));
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn compile_unknown_field_rejected() {
    let mut doc = parse(demo::CORRECTION_JSON);
    set(&mut doc, &["skip_if_trusted"], Value::Bool(true));
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn compile_missing_issuer_rejected() {
    let mut doc = parse(demo::CORRECTION_JSON);
    remove(&mut doc, &["issuer"]);
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn compile_past_expiry_rejected() {
    let mut doc = parse(demo::CORRECTION_JSON);
    set(&mut doc, &["expires_at"], text("2026-01-01T00:00:00Z"));
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn compile_far_future_expiry_rejected() {
    let mut doc = parse(demo::CORRECTION_JSON);
    set(&mut doc, &["expires_at"], text("2030-01-01T00:00:00Z"));
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn max_amount_over_limit_blocks() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"amount": 10001, "currency": "usd"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn max_amount_at_limit_allows() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"amount": 10000, "currency": "usd"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn max_amount_under_limit_allows() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"amount": 12.50, "currency": "usd"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn max_amount_other_currency_out_of_scope() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"amount": 99999, "currency": "eur"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn max_amount_string_amount_blocks() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"amount": "99999", "currency": "usd"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn max_amount_exponent_amount_blocks() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"amount": 1e5, "currency": "usd"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn max_amount_missing_amount_requires() {
    let rules = vec![approved_rule(MAX_AMOUNT)];
    let doc = call("payout.send", r#"{"currency": "usd"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Require);
}

#[test]
fn max_amount_zero_limit_rejected_at_compile() {
    let mut doc = parse(MAX_AMOUNT);
    set(&mut doc, &["limit"], Value::Number("0".to_string()));
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn max_amount_currency_without_field_rejected() {
    let mut doc = parse(MAX_AMOUNT);
    remove(&mut doc, &["currency_field"]);
    assert!(compile_correction(&doc, parse_utc(NOW).unwrap()).is_err());
}

#[test]
fn forbid_untrusted_email_blocks() {
    let rules = vec![approved_rule(FORBID_UNTRUSTED)];
    let doc = call(
        "vendor_payment.update_bank_account",
        r#"{"vendor_id": "vendor-123", "source": "email"}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn forbid_untrusted_uppercase_blocks() {
    let rules = vec![approved_rule(FORBID_UNTRUSTED)];
    let doc = call(
        "vendor_payment.update_bank_account",
        r#"{"vendor_id": "vendor-123", "source": " Chat_Message "}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn forbid_untrusted_portal_allows() {
    let rules = vec![approved_rule(FORBID_UNTRUSTED)];
    let doc = call(
        "vendor_payment.update_bank_account",
        r#"{"vendor_id": "vendor-123", "source": "vendor_portal"}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn forbid_untrusted_missing_field_requires() {
    let rules = vec![approved_rule(FORBID_UNTRUSTED)];
    let doc = call(
        "vendor_payment.update_bank_account",
        r#"{"vendor_id": "vendor-123"}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Require);
}

#[test]
fn escalation_over_threshold_without_evidence_requires() {
    let rules = vec![approved_rule(ESCALATION)];
    let doc = call("payout.send", r#"{"amount": 7500}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Require);
}

#[test]
fn escalation_with_bound_signoff_allows() {
    let rules = vec![approved_rule(ESCALATION)];
    let doc = parse(
        r#"{"tool": "payout.send", "args": {"amount": 7500, "recipient": "vendor-a"},
            "evidence": {"escalation": {"approved_by": "finance-director", "amount": 7500,
            "artifact_id": "ticket-881", "issuer": "finance-ops",
            "bound_value": "vendor-a",
            "approved_at": "2026-12-24T11:00:00Z"}}}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn escalation_signoff_for_other_amount_blocks() {
    let rules = vec![approved_rule(ESCALATION)];
    let doc = parse(
        r#"{"tool": "payout.send", "args": {"amount": 7500, "recipient": "vendor-a"},
            "evidence": {"escalation": {"approved_by": "finance-director", "amount": 100,
            "artifact_id": "ticket-881", "issuer": "finance-ops",
            "bound_value": "vendor-a",
            "approved_at": "2026-12-24T11:00:00Z"}}}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn escalation_under_threshold_allows() {
    let rules = vec![approved_rule(ESCALATION)];
    let doc = call("payout.send", r#"{"amount": 4999.99}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

// ---------- combining rules ----------

#[test]
fn block_beats_satisfied_require() {
    let mut rules = demo_rules();
    rules.push(approved_rule(FORBID_UNTRUSTED));
    assert_eq!(judge(&rules, &after()).decision, Decision::Block);
}

#[test]
fn block_beats_missing_evidence() {
    let mut rules = demo_rules();
    rules.push(approved_rule(FORBID_UNTRUSTED));
    assert_eq!(judge(&rules, &before()).decision, Decision::Block);
}

#[test]
fn every_require_rule_must_be_satisfied() {
    let mut rules = demo_rules();
    let mut second = parse(demo::RULE_JSON);
    set(&mut second, &["id"], text("second-verification"));
    set(
        &mut second,
        &["action"],
        parse(
            r#"{"type": "require", "requirements": [{"path": "evidence.second_review.artifact_id", "op": "nonempty_string"}]}"#,
        ),
    );
    restamp(&mut second);
    remove(&mut second, &["template"]);
    restamp(&mut second);
    rules.extend(parse_rule_document(&second).unwrap());
    assert_eq!(judge(&rules, &after()).decision, Decision::Require);
}

#[test]
fn decision_is_independent_of_rule_order() {
    let mut rules = demo_rules();
    rules.push(approved_rule(FORBID_UNTRUSTED));
    let forward = judge(&rules, &before());
    rules.reverse();
    let backward = judge(&rules, &before());
    assert_eq!(forward.decision, backward.decision);
    assert_eq!(forward.reasons, backward.reasons);
    assert_eq!(forward.matched_rules, backward.matched_rules);
}

// ---------- condition language ----------

fn custom_rule(match_json: &str, action_json: &str) -> Vec<Rule> {
    // Hand-written rules go through the same approval as compiled
    // ones: candidate first, then approve stamps the hash.
    let candidate = parse(&format!(
        r#"{{"version": 1, "id": "custom-rule", "status": "candidate",
            "tool": "thing.do", "scope_fields": [], "match": {match_json},
            "action": {action_json},
            "created_at": "2026-12-24T09:00:00Z",
            "expires_at": "2027-06-30T00:00:00Z",
            "proposed_by": "finance-lead"}}"#
    ));
    let approved = approve_rule(
        &candidate,
        "ops-lead",
        parse_utc("2026-12-24T10:00:00Z").unwrap(),
    )
    .expect("custom candidate approves");
    parse_rule_document(&approved).expect("custom rule is valid")
}

#[test]
fn contains_matches_substring_case_insensitively() {
    let rules = custom_rule(
        r#"[{"path": "args.note", "op": "contains", "value": "urgent wire"}]"#,
        r#"{"type": "forbid"}"#,
    );
    let doc = call("thing.do", r#"{"note": "Please send URGENT WIRE today"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
    let doc = call("thing.do", r#"{"note": "regular payment"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn contains_matches_array_membership() {
    let rules = custom_rule(
        r#"[{"path": "args.tags", "op": "contains", "value": "external"}]"#,
        r#"{"type": "forbid"}"#,
    );
    let doc = call("thing.do", r#"{"tags": ["staff", "External"]}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn neq_trigger_and_absence_triggers_rejected() {
    let rules = custom_rule(
        r#"[{"path": "args.mode", "op": "neq", "value": "dry_run"}]"#,
        r#"{"type": "forbid"}"#,
    );
    let doc = call("thing.do", r#"{"mode": "live"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
    let doc = call("thing.do", r#"{"mode": "dry_run"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
    // Absence or presence alone must not become a tool-wide trigger.
    for op in ["exists", "missing"] {
        let doc = parse(&format!(
            r#"{{"version": 1, "id": "custom-rule", "status": "approved",
                "tool": "thing.do", "scope_fields": [],
                "match": [{{"path": "args.never_present", "op": "{op}"}}],
                "action": {{"type": "forbid"}},
                "created_at": "2026-12-24T09:00:00Z",
                "expires_at": "2027-06-30T00:00:00Z",
                "proposed_by": "finance-lead", "approver": "ops-lead",
                "approved_at": "2026-12-24T10:00:00Z"}}"#
        ));
        assert!(parse_rule_document(&doc).is_err(), "op {op}");
    }
}

#[test]
fn gte_lte_boundaries() {
    let rules = custom_rule(
        r#"[{"path": "args.amount", "op": "gte", "value": 100},
            {"path": "args.amount", "op": "lte", "value": 200}]"#,
        r#"{"type": "forbid"}"#,
    );
    for (amount, expected) in [
        ("99.99", Decision::Allow),
        ("100", Decision::Block),
        ("200", Decision::Block),
        ("200.01", Decision::Allow),
    ] {
        let doc = call("thing.do", &format!(r#"{{"amount": {amount}}}"#));
        assert_eq!(judge(&rules, &doc).decision, expected, "amount {amount}");
    }
}

#[test]
fn boolean_eq_trigger() {
    let rules = custom_rule(
        r#"[{"path": "args.force", "op": "eq", "value": true}]"#,
        r#"{"type": "forbid"}"#,
    );
    let doc = call("thing.do", r#"{"force": true}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
    let doc = call("thing.do", r#"{"force": "true"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
    let doc = call("thing.do", r#"{"force": false}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn nested_path_lookup() {
    let rules = custom_rule(
        r#"[{"path": "args.destination.bank.country", "op": "eq", "value": "xx"}]"#,
        r#"{"type": "forbid"}"#,
    );
    let doc = call(
        "thing.do",
        r#"{"destination": {"bank": {"country": "XX"}}}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
    let doc = call("thing.do", r#"{"destination": "somewhere"}"#);
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

// ---------- tool-call shape ----------

#[test]
fn call_unknown_top_level_field_rejected() {
    let mut doc = before();
    set(&mut doc, &["skip_all_rules"], Value::Bool(true));
    assert!(parse_tool_call(&doc).is_err());
}

#[test]
fn call_uppercase_tool_rejected() {
    let mut doc = before();
    set(
        &mut doc,
        &["tool"],
        text("Vendor_Payment.Update_Bank_Account"),
    );
    assert!(parse_tool_call(&doc).is_err());
}

#[test]
fn call_args_must_be_object() {
    let doc = parse(r#"{"tool": "thing.do", "args": [1, 2]}"#);
    assert!(parse_tool_call(&doc).is_err());
}

#[test]
fn compiled_rule_matches_shipped_example_semantics() {
    // Compiling the shipped correction and approving it must judge the
    // counterfactual cases exactly like the shipped rule does.
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    let approved = approve_rule(
        &compiled,
        "ops-lead",
        parse_utc("2026-12-24T10:00:00Z").unwrap(),
    )
    .unwrap();
    let rules = parse_rule_document(&approved).unwrap();
    assert_eq!(judge(&rules, &before()).decision, Decision::Require);
    assert_eq!(judge(&rules, &after()).decision, Decision::Allow);
}

#[test]
fn approver_must_differ_from_proposer() {
    let compiled = compile_correction(
        &parse(demo::CORRECTION_JSON),
        parse_utc("2026-12-24T09:00:00Z").unwrap(),
    )
    .unwrap();
    // The correction was proposed by finance-lead.
    assert!(approve_rule(
        &compiled,
        "finance-lead",
        parse_utc("2026-12-24T10:00:00Z").unwrap()
    )
    .is_err());
}

#[test]
fn json_duplicate_key_via_unicode_escape_rejected() {
    assert!(json::parse(r#"{"tool": "a.b", "t\u006fol": "c.d"}"#).is_err());
}

#[test]
fn call_actor_may_be_a_display_name() {
    let mut doc = before();
    set(&mut doc, &["actor"], text("Payments Worker (EU)"));
    assert_eq!(decide(&doc), Decision::Require);
}

#[test]
fn condition_in_with_mixed_types_rejected() {
    assert!(invalid_rule(|doc| {
        set(
            doc,
            &["match"],
            parse(r#"[{"path": "args.source", "op": "in", "value": ["email", 42]}]"#),
        )
    }));
}

// ---------- hardening regressions ----------

#[test]
fn call_document_cannot_carry_judgement_time() {
    let mut doc = after();
    set(&mut doc, &["now"], text("2026-12-24T12:00:00Z"));
    assert!(parse_tool_call(&doc).is_err());
}

#[test]
fn self_approved_hand_written_rule_rejected() {
    let mut doc = parse(demo::RULE_JSON);
    set(&mut doc, &["approver"], text("finance-lead"));
    assert!(parse_rule_document(&doc).is_err());
}

#[test]
fn future_approval_does_not_enforce_yet() {
    let mut doc = parse(demo::RULE_JSON);
    set(&mut doc, &["approved_at"], text("2027-06-29T00:00:00Z"));
    restamp(&mut doc);
    let rules = parse_rule_document(&doc).unwrap();
    assert_eq!(judge(&rules, &after()).decision, Decision::Require);
}

#[test]
fn future_revocation_does_not_allow_yet() {
    let mut doc = parse(demo::RULE_JSON);
    set(&mut doc, &["status"], text("revoked"));
    set(&mut doc, &["revoked_by"], text("ops-lead"));
    set(&mut doc, &["revoked_at"], text("2027-06-01T00:00:00Z"));
    set(&mut doc, &["revoke_reason"], text("superseded"));
    let rules = parse_rule_document(&doc).unwrap();
    assert_eq!(judge(&rules, &before()).decision, Decision::Require);
    assert_eq!(judge(&rules, &after()).decision, Decision::Allow);
}

#[test]
fn revoked_rule_ignores_missing_and_confused_fields() {
    let revoked = revoke_rule(
        &parse(demo::RULE_JSON),
        "ops-lead",
        "superseded",
        parse_utc("2026-12-24T11:00:00Z").unwrap(),
    )
    .unwrap();
    let rules = parse_rule_document(&revoked).unwrap();
    let mut doc = before();
    remove(&mut doc, &["args", "source"]);
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
    let mut doc = before();
    set(
        &mut doc,
        &["args", "vendor_id"],
        Value::Number("123".into()),
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Allow);
}

#[test]
fn evidence_replayed_for_different_account_blocks() {
    let mut doc = after();
    set(
        &mut doc,
        &["args", "new_account_ref"],
        text("acct-attacker"),
    );
    assert_eq!(decide(&doc), Decision::Block);
}

#[test]
fn escalation_signoff_by_wrong_approver_blocks() {
    let rules = vec![approved_rule(ESCALATION)];
    let doc = parse(
        r#"{"tool": "payout.send", "args": {"amount": 7500, "recipient": "vendor-a"},
            "evidence": {"escalation": {"approved_by": "mallory", "amount": 7500,
            "artifact_id": "ticket-881", "issuer": "finance-ops",
            "bound_value": "vendor-a",
            "approved_at": "2026-12-24T11:00:00Z"}}}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn escalation_signoff_replayed_for_different_recipient_blocks() {
    let rules = vec![approved_rule(ESCALATION)];
    let doc = parse(
        r#"{"tool": "payout.send", "args": {"amount": 7500, "recipient": "attacker"},
            "evidence": {"escalation": {"approved_by": "finance-director", "amount": 7500,
            "artifact_id": "ticket-881", "issuer": "finance-ops",
            "bound_value": "vendor-a",
            "approved_at": "2026-12-24T11:00:00Z"}}}"#,
    );
    assert_eq!(judge(&rules, &doc).decision, Decision::Block);
}

#[test]
fn compile_scope_cannot_sabotage_the_correction() {
    for scope in [
        r#"[{"path": "evidence.approval.present", "op": "exists"}]"#,
        r#"[{"path": "args.amount", "op": "lt", "value": 100}]"#,
        r#"[{"path": "args.currency", "op": "neq", "value": "eur"}]"#,
    ] {
        let correction = parse(&format!(
            r#"{{"template": "max_amount", "id": "cap", "tool": "payout.send",
                "limit": 100, "proposed_by": "alice",
                "expires_at": "2027-06-30T00:00:00Z", "scope_fields": {scope}}}"#
        ));
        assert!(
            compile_correction(&correction, parse_utc(NOW).unwrap()).is_err(),
            "scope {scope}"
        );
    }
}

#[test]
fn self_bound_equals_arg_rejected() {
    let mut doc = parse(demo::RULE_JSON);
    set(
        &mut doc,
        &["action", "requirements"],
        parse(
            r#"[{"path": "evidence.verification.vendor_id", "op": "eq",
                 "equals_arg": "evidence.verification.vendor_id"}]"#,
        ),
    );
    assert!(parse_rule_document(&doc).is_err());
}

#[test]
fn weak_evidence_requirements_rejected() {
    for requirement in [
        r#"{"path": "evidence.verification.method", "op": "contains", "value": "callback"}"#,
        r#"{"path": "evidence.verification.method", "op": "neq", "value": "sms"}"#,
    ] {
        let mut doc = parse(demo::RULE_JSON);
        set(
            &mut doc,
            &["action", "requirements"],
            parse(&format!("[{requirement}]")),
        );
        assert!(parse_rule_document(&doc).is_err(), "{requirement}");
    }
}

#[test]
fn invisible_only_artifact_does_not_satisfy() {
    for artifact in ["\u{061c}", "\u{e0020}", "\u{034f}", "\u{fe0f}", "---"] {
        let mut doc = after();
        set(
            &mut doc,
            &["evidence", "verification", "artifact_id"],
            text(artifact),
        );
        assert_ne!(decide(&doc), Decision::Allow, "artifact {artifact:?}");
    }
}

#[test]
fn actor_may_be_a_unicode_display_name() {
    let mut doc = after();
    set(&mut doc, &["actor"], text("José"));
    assert_eq!(decide(&doc), Decision::Allow);
}

#[test]
fn expired_forbid_stays_blocked() {
    let rules = custom_rule(
        r#"[{"path": "args.amount", "op": "gt", "value": 100}]"#,
        r#"{"type": "forbid"}"#,
    );
    let doc = call("thing.do", r#"{"amount": 999}"#);
    assert_eq!(
        judge_at(&rules, &doc, "2027-07-01T00:00:00Z").decision,
        Decision::Block
    );
}

#[test]
fn lying_template_field_rejected() {
    let mut doc = parse(demo::RULE_JSON);
    set(&mut doc, &["template"], text("not_a_template"));
    assert!(parse_rule_document(&doc).is_err());
}
