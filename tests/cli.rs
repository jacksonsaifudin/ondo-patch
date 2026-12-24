use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_ondo-patch")
}

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("examples")
}

fn run(args: &[&str]) -> Output {
    Command::new(bin())
        .args(args)
        .output()
        .expect("binary runs")
}

fn run_stdin(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("binary spawns");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("binary finishes")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

fn temp_dir(label: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("ondo-patch-test-{}-{}", std::process::id(), label));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(path: &Path, contents: &str) {
    std::fs::write(path, contents).expect("write fixture");
}

#[test]
fn demo_text_exits_zero_and_shows_decisions() {
    let output = run(&["demo"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("REQUIRE"));
    assert!(text.contains("ALLOW"));
    assert!(text.contains("BLOCK"));
}

#[test]
fn demo_json_exits_zero() {
    let output = run(&["demo", "--format", "json"]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("\"decision\": \"REQUIRE\""));
    assert!(text.contains("\"ok\": true"));
}

#[test]
fn check_before_exits_require() {
    let rule = examples().join("rule.json");
    let call = examples().join("toolcall-before.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).starts_with("REQUIRE"));
}

#[test]
fn check_after_exits_allow_json() {
    let rule = examples().join("rule.json");
    let call = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("\"decision\": \"ALLOW\""));
}

#[test]
fn check_legitimate_exits_allow() {
    let rule = examples().join("rule.json");
    let call = examples().join("toolcall-legitimate.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn check_malformed_call_fails_closed_block() {
    let dir = temp_dir("malformed-call");
    let call = dir.join("call.json");
    write(
        &call,
        r#"{"tool": "vendor_payment.update_bank_account", "tool": "x.y"}"#,
    );
    let rule = examples().join("rule.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout(&output).contains("\"decision\": \"BLOCK\""));
}

#[test]
fn check_malformed_rule_fails_closed_block() {
    let dir = temp_dir("malformed-rule");
    let rule = dir.join("rule.json");
    write(&rule, r#"{"version": 1, "allow_everything": true}"#);
    let call = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout(&output).starts_with("BLOCK"));
}

#[test]
fn check_missing_rule_file_fails_closed_block() {
    let call = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        "/nonexistent/rule.json",
        "--call",
        call.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3));
}

#[test]
fn check_call_from_stdin() {
    let rule = examples().join("rule.json");
    let call_text = std::fs::read_to_string(examples().join("toolcall-before.json")).unwrap();
    let output = run_stdin(
        &["check", "--rule", rule.to_str().unwrap(), "--call", "-"],
        &call_text,
    );
    assert_eq!(output.status.code(), Some(2));
}

#[test]
fn check_now_override_expires_rule() {
    let rule = examples().join("rule.json");
    let call = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
        "--now",
        "2027-07-01T00:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).contains("rule_expired"));
}

#[test]
fn validate_example_rule() {
    let rule = examples().join("rule.json");
    let output = run(&["validate", "--rule", rule.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("vendor-bank-change-verification"));
}

#[test]
fn validate_invalid_rule_exits_four() {
    let dir = temp_dir("validate-invalid");
    let rule = dir.join("rule.json");
    write(&rule, r#"{"version": 1}"#);
    let output = run(&["validate", "--rule", rule.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn compile_approve_check_flow() {
    let dir = temp_dir("flow");
    let rule = dir.join("rule.json");
    let correction = examples().join("correction.json");
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        rule.to_str().unwrap(),
        "--now",
        "2026-12-24T09:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));

    // Candidate: even the verified call must wait for approval.
    let after = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        after.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stdout(&output).contains("rule_not_approved"));

    let output = run(&[
        "approve",
        "--rule",
        rule.to_str().unwrap(),
        "--approver",
        "ops-lead",
        "--now",
        "2026-12-24T10:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));

    let before = examples().join("toolcall-before.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        before.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(2));

    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        after.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0));

    let output = run(&[
        "revoke",
        "--rule",
        rule.to_str().unwrap(),
        "--by",
        "ops-lead",
        "--reason",
        "superseded",
        "--now",
        "2026-12-24T11:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0), "stderr: {}", stderr(&output));

    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        before.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0));
}

#[test]
fn compile_refuses_to_overwrite_without_force() {
    let dir = temp_dir("overwrite");
    let rule = dir.join("rule.json");
    write(&rule, "existing contents");
    let correction = examples().join("correction.json");
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        rule.to_str().unwrap(),
        "--now",
        "2026-12-24T09:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(std::fs::read_to_string(&rule).unwrap(), "existing contents");

    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        rule.to_str().unwrap(),
        "--now",
        "2026-12-24T09:00:00Z",
        "--force",
    ]);
    assert_eq!(output.status.code(), Some(0));
    assert!(std::fs::read_to_string(&rule)
        .unwrap()
        .contains("\"status\": \"candidate\""));
}

#[cfg(unix)]
#[test]
fn written_rule_is_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir("mode");
    let rule = dir.join("rule.json");
    let correction = examples().join("correction.json");
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        rule.to_str().unwrap(),
        "--now",
        "2026-12-24T09:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let mode = std::fs::metadata(&rule).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[cfg(unix)]
#[test]
fn compile_refuses_symlink_target() {
    let dir = temp_dir("symlink");
    let real = dir.join("real.json");
    write(&real, "do not touch");
    let link = dir.join("link.json");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let correction = examples().join("correction.json");
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        link.to_str().unwrap(),
        "--now",
        "2026-12-24T09:00:00Z",
        "--force",
    ]);
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(std::fs::read_to_string(&real).unwrap(), "do not touch");
}

#[test]
fn compile_invalid_correction_writes_nothing() {
    let dir = temp_dir("invalid-correction");
    let correction = dir.join("correction.json");
    write(
        &correction,
        r#"{"template": "require_verification", "api_key": "sk-live-do-not-print"}"#,
    );
    let rule = dir.join("rule.json");
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        rule.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(4));
    assert!(!rule.exists());
    assert!(!stderr(&output).contains("sk-live-do-not-print"));
}

#[test]
fn oversized_input_is_rejected() {
    let dir = temp_dir("oversized");
    let rule = dir.join("rule.json");
    let big = format!("{{\"pad\": \"{}\"}}", "x".repeat(300_000));
    write(&rule, &big);
    let output = run(&["validate", "--rule", rule.to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn unknown_command_exits_four() {
    let output = run(&["frobnicate"]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn check_without_rule_exits_four() {
    let output = run(&["check", "--call", "whatever.json"]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn help_and_version() {
    let output = run(&["--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("EXIT CODES"));
    let output = run(&["--version"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("ondo-patch"));
}

#[test]
fn check_invalid_now_fails_closed_block() {
    let rule = examples().join("rule.json");
    let call = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        call.to_str().unwrap(),
        "--now",
        "next tuesday",
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout(&output).starts_with("BLOCK"));
}

#[test]
fn duplicate_singleton_flag_rejected() {
    let rule = examples().join("rule.json");
    let before = examples().join("toolcall-before.json");
    let after = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        before.to_str().unwrap(),
        "--call",
        after.to_str().unwrap(),
        "--now",
        "2026-12-24T12:00:00Z",
    ]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn subcommand_help_exits_zero() {
    let output = run(&["check", "--help"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(stdout(&output).contains("EXIT CODES"));
    let output = run(&["--help", "extra"]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn check_missing_files_block_with_distinct_codes() {
    let after = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        "/nonexistent/rule.json",
        "--call",
        after.to_str().unwrap(),
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout(&output).contains("rule_unreadable"));
    let rule = examples().join("rule.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        "/nonexistent/call.json",
    ]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout(&output).contains("call_unreadable"));
}

#[test]
fn compile_refuses_to_overwrite_its_own_correction() {
    let dir = temp_dir("same-path");
    let correction = dir.join("correction.json");
    write(
        &correction,
        &std::fs::read_to_string(examples().join("correction.json")).unwrap(),
    );
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        correction.to_str().unwrap(),
        "--force",
    ]);
    assert_eq!(output.status.code(), Some(4));
    assert!(std::fs::read_to_string(&correction)
        .unwrap()
        .contains("require_verification"));
}

#[test]
fn irrelevant_flag_for_command_rejected() {
    let output = run(&["demo", "--rule", "/nonexistent/rule.json"]);
    assert_eq!(output.status.code(), Some(4));
    let rule = examples().join("rule.json");
    let after = examples().join("toolcall-after.json");
    let output = run(&[
        "check",
        "--rule",
        rule.to_str().unwrap(),
        "--call",
        after.to_str().unwrap(),
        "--force",
    ]);
    assert_eq!(output.status.code(), Some(4));
}

#[test]
fn unknown_flag_value_is_not_echoed() {
    let output = run(&["check", "--SECRETVALUE123"]);
    assert_eq!(output.status.code(), Some(4));
    assert!(!stderr(&output).contains("SECRETVALUE123"));
}

#[test]
fn compile_out_dash_rejected() {
    let correction = examples().join("correction.json");
    let output = run(&[
        "compile",
        "--in",
        correction.to_str().unwrap(),
        "--out",
        "-",
    ]);
    assert_eq!(output.status.code(), Some(4));
    assert!(!std::path::Path::new("-").exists());
}
