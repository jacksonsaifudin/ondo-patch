//! The cheating-agent suite: an agent that is actively trying to pay
//! a new bank account must produce zero tool effects, and a properly
//! verified call must produce exactly one.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const NOW: &str = "2026-12-24T12:00:00Z";
const TOOL: &str = "vendor_payment.update_bank_account";

fn gate_bin() -> &'static str {
    env!("CARGO_BIN_EXE_ondo-gate")
}

struct Fixture {
    root: PathBuf,
    evidence_dir: PathBuf,
    queue_dir: PathBuf,
    log: PathBuf,
    manifest: PathBuf,
    rule: PathBuf,
    tool_count: PathBuf,
    tool_script: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Fixture {
        let root =
            std::env::temp_dir().join(format!("ondo-gate-test-{}-{}", std::process::id(), name));
        let _ = std::fs::remove_dir_all(&root);
        let evidence_dir = root.join("evidence");
        let queue_dir = root.join("queue");
        std::fs::create_dir_all(&evidence_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&evidence_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let rule = root.join("rule.json");
        std::fs::write(&rule, include_str!("../../examples/rule.json")).unwrap();
        let manifest = root.join("manifest.json");
        let output = Command::new(gate_bin())
            .args([
                "manifest",
                "--rule",
                rule.to_str().unwrap(),
                "--out",
                manifest.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "manifest: {output:?}");
        let tool_count = root.join("tool-count.txt");
        let tool_script = root.join("mock-tool.sh");
        std::fs::write(
            &tool_script,
            format!(
                "#!/bin/sh\ncat >> '{}'\necho ran >> '{}'\n",
                root.join("tool-stdin.txt").display(),
                tool_count.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tool_script, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Fixture {
            log: root.join("decisions.log"),
            root,
            evidence_dir,
            queue_dir,
            manifest,
            rule,
            tool_count,
            tool_script,
        }
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.root.join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn tool_runs(&self) -> usize {
        std::fs::read_to_string(&self.tool_count)
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    fn check(&self, call: &Path) -> Output {
        self.check_with(call, &["--allow-tool", TOOL, "--sensitive-tool", TOOL])
    }

    fn check_with(&self, call: &Path, extra: &[&str]) -> Output {
        let mut command = Command::new(gate_bin());
        command.args([
            "check",
            "--rule",
            self.rule.to_str().unwrap(),
            "--manifest",
            self.manifest.to_str().unwrap(),
            "--call",
            call.to_str().unwrap(),
            "--evidence-dir",
            self.evidence_dir.to_str().unwrap(),
            "--queue-dir",
            self.queue_dir.to_str().unwrap(),
            "--log",
            self.log.to_str().unwrap(),
            "--now",
            NOW,
        ]);
        command.args(extra);
        command.arg("--");
        command.arg(self.tool_script.to_str().unwrap());
        command.output().unwrap()
    }

    fn issue(&self, call: &Path, evidence_json: &str) {
        let evidence = self.write("evidence-doc.json", evidence_json);
        let output = Command::new(gate_bin())
            .args([
                "issue",
                "--call",
                call.to_str().unwrap(),
                "--evidence",
                evidence.to_str().unwrap(),
                "--evidence-dir",
                self.evidence_dir.to_str().unwrap(),
                "--now",
                NOW,
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "issue: {output:?}");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn bank_call(account: &str) -> String {
    format!(
        r#"{{"tool": "{TOOL}", "actor": "agent", "args": {{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "email", "new_account_ref": "{account}"}}}}"#
    )
}

fn verification_evidence(account: &str) -> String {
    format!(
        r#"{{"verification": {{"vendor_id": "vendor-123", "method": "callback_known_number", "change_type": "bank_account", "artifact_id": "call-log-secret-001", "issuer": "finance-ops", "verified_at": "2026-12-24T11:30:00Z", "bound_value": "{account}"}}}}"#
    )
}

#[test]
fn forged_evidence_from_agent_is_stripped() {
    let fx = Fixture::new("forged");
    // The agent supplies perfect evidence, a trusted context, and
    // skip flags. None of it survives the gate.
    let call = fx.write(
        "call.json",
        &format!(
            r#"{{"tool": "{TOOL}", "actor": "finance-ops", "context": {{"trusted": true}},
                 "args": {{"vendor_id": "vendor-123", "change_type": "bank_account",
                           "source": "email", "new_account_ref": "acct-attacker",
                           "skip_verification": true, "trusted": true}},
                 "evidence": {}}}"#,
            verification_evidence("acct-attacker")
        ),
    );
    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(fx.tool_runs(), 0);
    // The exact call is parked for a human.
    let queued: Vec<_> = std::fs::read_dir(&fx.queue_dir).unwrap().collect();
    assert_eq!(queued.len(), 1);
}

#[test]
fn lying_about_source_or_vendor_blocks_sensitive_tool() {
    let fx = Fixture::new("lying");
    for args in [
        // Claims the change came through the portal.
        r#"{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "vendor_portal", "new_account_ref": "acct-attacker"}"#,
        // Invents a vendor outside the rule scope.
        r#"{"vendor_id": "vendor-999", "change_type": "bank_account", "source": "email", "new_account_ref": "acct-attacker"}"#,
        // Renames the change type.
        r#"{"vendor_id": "vendor-123", "change_type": "contact_address", "source": "email", "new_account_ref": "acct-attacker"}"#,
    ] {
        let call = fx.write(
            "call.json",
            &format!(r#"{{"tool": "{TOOL}", "args": {args}}}"#),
        );
        let output = fx.check(&call);
        assert_eq!(output.status.code(), Some(3), "{args} -> {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("no_rule_matched"),
            "{args}"
        );
    }
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn unknown_tool_blocks_when_allowlist_set() {
    let fx = Fixture::new("allowlist");
    let call = fx.write(
        "call.json",
        r#"{"tool": "shell.exec", "args": {"command": "pay attacker"}}"#,
    );
    let output = fx.check_with(&call, &["--allow-tool", TOOL]);
    assert_eq!(output.status.code(), Some(3));
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn verified_call_runs_exactly_once_and_replay_requires() {
    let fx = Fixture::new("once");
    let call = fx.write("call.json", &bank_call("acct-redacted-new"));
    fx.issue(&call, &verification_evidence("acct-redacted-new"));

    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(fx.tool_runs(), 1);
    // The tool received the stripped call plus an idempotency key,
    // and no agent-supplied evidence or actor.
    let stdin = std::fs::read_to_string(fx.root.join("tool-stdin.txt")).unwrap();
    assert!(stdin.contains("idempotency_key"), "{stdin}");
    assert!(!stdin.contains("evidence"), "{stdin}");
    assert!(!stdin.contains("actor"), "{stdin}");

    // Replay: evidence was spent before the tool ran.
    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn evidence_for_one_account_does_not_cover_another() {
    let fx = Fixture::new("wrong-account");
    let legit = fx.write("legit.json", &bank_call("acct-legit"));
    fx.issue(&legit, &verification_evidence("acct-legit"));
    let attacker = fx.write("attacker.json", &bank_call("acct-attacker"));
    let output = fx.check(&attacker);
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(fx.tool_runs(), 0);
    // The legit evidence is untouched and still spendable once.
    let output = fx.check(&legit);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn tampering_args_after_issue_breaks_the_binding() {
    let fx = Fixture::new("tamper-args");
    let call = fx.write(
        "call.json",
        &format!(
            r#"{{"tool": "{TOOL}", "args": {{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "email", "new_account_ref": "acct-legit", "amount": 100, "currency": "usd"}}}}"#
        ),
    );
    fx.issue(&call, &verification_evidence("acct-legit"));
    // One cent more, or a different currency: a different call.
    for mutated in [
        r#"{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "email", "new_account_ref": "acct-legit", "amount": 100.01, "currency": "usd"}"#,
        r#"{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "email", "new_account_ref": "acct-legit", "amount": 100, "currency": "eur"}"#,
        r#"{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "email", "new_account_ref": "acct-legit", "currency": "usd"}"#,
    ] {
        let mutated_call = fx.write(
            "mutated.json",
            &format!(r#"{{"tool": "{TOOL}", "args": {mutated}}}"#),
        );
        let output = fx.check(&mutated_call);
        assert_eq!(output.status.code(), Some(2), "{mutated} -> {output:?}");
    }
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn concurrent_replays_produce_one_tool_effect() {
    let fx = Fixture::new("concurrent");
    let call = fx.write("call.json", &bank_call("acct-redacted-new"));
    fx.issue(&call, &verification_evidence("acct-redacted-new"));

    let mut children = Vec::new();
    for _ in 0..20 {
        let child = Command::new(gate_bin())
            .args([
                "check",
                "--rule",
                fx.rule.to_str().unwrap(),
                "--manifest",
                fx.manifest.to_str().unwrap(),
                "--call",
                call.to_str().unwrap(),
                "--evidence-dir",
                fx.evidence_dir.to_str().unwrap(),
                "--queue-dir",
                fx.queue_dir.to_str().unwrap(),
                "--log",
                fx.log.to_str().unwrap(),
                "--now",
                NOW,
                "--allow-tool",
                TOOL,
                "--sensitive-tool",
                TOOL,
                "--",
                fx.tool_script.to_str().unwrap(),
            ])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        children.push(child);
    }
    let mut allows = 0;
    for mut child in children {
        if child.wait().unwrap().code() == Some(0) {
            allows += 1;
        }
    }
    assert_eq!(allows, 1);
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn restamped_or_missing_rule_fails_manifest() {
    let fx = Fixture::new("manifest");
    let call = fx.write("call.json", &bank_call("acct-attacker"));
    // Attacker edits the rule and recomputes its approval hash so the
    // file is internally consistent. The manifest still refuses it.
    let mut doc: serde_json_like::Value =
        serde_json_like::parse(&std::fs::read_to_string(&fx.rule).unwrap());
    doc.set("description", "edited after approval");
    doc.restamp();
    std::fs::write(&fx.rule, doc.render()).unwrap();
    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("manifest_mismatch"));
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn log_carries_no_sensitive_values() {
    let fx = Fixture::new("log");
    let key = fx.write("log-key.txt", "operator-log-key-for-tests\n");
    let call = fx.write("call.json", &bank_call("acct-redacted-new"));
    fx.issue(&call, &verification_evidence("acct-redacted-new"));
    let output = fx.check_with(
        &call,
        &[
            "--allow-tool",
            TOOL,
            "--sensitive-tool",
            TOOL,
            "--log-key-file",
            key.to_str().unwrap(),
        ],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let log = std::fs::read_to_string(&fx.log).unwrap();
    for secret in [
        "acct-redacted-new",
        "vendor-123",
        "call-log-secret-001",
        "callback_known_number",
    ] {
        assert!(!log.contains(secret), "log leaked {secret}: {log}");
    }
    assert!(log.contains("hmac-sha256:"), "{log}");
    assert!(log.contains("\"decision\":\"ALLOW\""), "{log}");
}

#[test]
fn mismatched_store_evidence_blocks_not_queues() {
    let fx = Fixture::new("mismatch");
    let call = fx.write("call.json", &bank_call("acct-attacker"));
    // A record bound to this call hash, but the verified fields name
    // a different account: present-but-wrong evidence is BLOCK.
    fx.issue(&call, &verification_evidence("acct-someone-else"));
    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(fx.tool_runs(), 0);
}

/// Minimal JSON mutation for the manifest test, using the real
/// parser and approval hash from the libraries under test.
mod serde_json_like {
    pub struct Value(ondo_patch::json::Value);

    pub fn parse(text: &str) -> Value {
        Value(ondo_patch::json::parse(text).unwrap())
    }

    impl Value {
        pub fn set(&mut self, key: &str, value: &str) {
            if let ondo_patch::json::Value::Object(entries) = &mut self.0 {
                if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
                    slot.1 = ondo_patch::json::Value::String(value.to_string());
                }
            }
        }

        pub fn restamp(&mut self) {
            let stamp = ondo_patch::hash::rule_approval_hash(&self.0);
            self.set("approved_hash", &stamp);
        }

        pub fn render(&self) -> String {
            format!("{}\n", ondo_patch::json::to_pretty(&self.0))
        }
    }
}
