//! Regressions for the gate hardening round: configuration that
//! used to fail open, lifecycle tampering past the manifest, and
//! evidence handling that burned or duplicated a spend.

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
            std::env::temp_dir().join(format!("ondo-gate-hard-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let evidence_dir = root.join("evidence");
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
                "#!/bin/sh\ncat > /dev/null\necho ran >> '{}'\n",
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
            queue_dir: root.join("queue"),
            root,
            evidence_dir,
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

    fn check_args(&self, call: &Path, extra: &[&str], with_tool: bool) -> Output {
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
        if with_tool {
            command.arg("--");
            command.arg(self.tool_script.to_str().unwrap());
        }
        command.output().unwrap()
    }

    fn check(&self, call: &Path) -> Output {
        self.check_args(
            call,
            &["--allow-tool", TOOL, "--sensitive-tool", TOOL],
            true,
        )
    }

    fn issue(&self, call: &Path, evidence_json: &str) -> Output {
        let evidence = self.write("evidence-doc.json", evidence_json);
        Command::new(gate_bin())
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
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn bank_call(tool: &str, account: &str) -> String {
    format!(
        r#"{{"tool": "{tool}", "args": {{"vendor_id": "vendor-123", "change_type": "bank_account", "source": "email", "new_account_ref": "{account}"}}}}"#
    )
}

fn evidence(account: &str) -> String {
    format!(
        r#"{{"verification": {{"vendor_id": "vendor-123", "method": "callback_known_number", "change_type": "bank_account", "artifact_id": "call-log-001", "issuer": "finance-ops", "verified_at": "2026-12-24T11:30:00Z", "bound_value": "{account}"}}}}"#
    )
}

#[test]
fn alias_tool_without_allowlist_never_reaches_the_tool() {
    let fx = Fixture::new("alias");
    for tool in [
        "vendor_payment.update-bank-account",
        "payments.update_bank_account",
        "shell.exec",
    ] {
        let call = fx.write("call.json", &bank_call(tool, "acct-attacker"));
        // No --allow-tool at all: misconfigured, BLOCK.
        let output = fx.check_args(&call, &["--sensitive-tool", TOOL], true);
        assert_eq!(output.status.code(), Some(3), "{tool}: {output:?}");
        // Allowlisted real tool only: alias is not allowed.
        let output = fx.check(&call);
        assert_eq!(output.status.code(), Some(3), "{tool}: {output:?}");
    }
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn mistyped_sensitive_tool_fails_closed() {
    let fx = Fixture::new("typo");
    let call = fx.write("call.json", &bank_call(TOOL, "acct-attacker"));
    let output = fx.check_args(
        &call,
        &[
            "--allow-tool",
            TOOL,
            "--sensitive-tool",
            "Vendor_Payment.Update_Bank_Account",
        ],
        true,
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("gate_misconfigured"));
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn lifecycle_flip_past_the_manifest_blocks() {
    let fx = Fixture::new("flip");
    let call = fx.write("call.json", &bank_call(TOOL, "acct-attacker"));
    // Flip approved -> revoked without touching approved_hash or
    // the manifest. The manifest pins status, so this is caught.
    let mut doc = ondo_patch::json::parse(&std::fs::read_to_string(&fx.rule).unwrap()).unwrap();
    if let ondo_patch::json::Value::Object(entries) = &mut doc {
        for (key, value) in entries.iter_mut() {
            if key == "status" {
                *value = ondo_patch::json::Value::String("revoked".to_string());
            }
        }
        entries.push((
            "revoked_by".to_string(),
            ondo_patch::json::Value::String("attacker".to_string()),
        ));
        entries.push((
            "revoked_at".to_string(),
            ondo_patch::json::Value::String("2026-12-24T11:00:00Z".to_string()),
        ));
        entries.push((
            "revoke_reason".to_string(),
            ondo_patch::json::Value::String("whatever".to_string()),
        ));
    }
    std::fs::write(&fx.rule, format!("{}\n", ondo_patch::json::to_pretty(&doc))).unwrap();
    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("manifest_mismatch"));
    assert_eq!(fx.tool_runs(), 0);
}

#[test]
fn dry_run_does_not_burn_evidence() {
    let fx = Fixture::new("dry");
    let call = fx.write("call.json", &bank_call(TOOL, "acct-legit"));
    assert!(fx.issue(&call, &evidence("acct-legit")).status.success());
    let dry = fx.check_args(
        &call,
        &["--allow-tool", TOOL, "--sensitive-tool", TOOL],
        false,
    );
    // 6, not 0: a probe must never read as an authorization.
    assert_eq!(dry.status.code(), Some(6), "{dry:?}");
    assert_eq!(fx.tool_runs(), 0);
    // The real run still spends the evidence, exactly once.
    let real = fx.check(&call);
    assert_eq!(real.status.code(), Some(0), "{real:?}");
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn duplicate_issue_mints_no_second_spend() {
    let fx = Fixture::new("dup-issue");
    let call = fx.write("call.json", &bank_call(TOOL, "acct-legit"));
    assert!(fx.issue(&call, &evidence("acct-legit")).status.success());
    let second = fx.issue(&call, &evidence("acct-legit"));
    assert!(!second.status.success(), "{second:?}");
    assert_eq!(fx.check(&call).status.code(), Some(0));
    assert_eq!(fx.check(&call).status.code(), Some(2));
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn wrong_record_beside_the_right_one_still_allows_once() {
    let fx = Fixture::new("wrong-beside-right");
    let call = fx.write("call.json", &bank_call(TOOL, "acct-legit"));
    // File a wrong record first, then the right one by hand (issue
    // dedupe would refuse the second, so write records directly).
    let hash = {
        let output = Command::new(gate_bin())
            .args(["hash-call", "--call", call.to_str().unwrap()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    };
    for (name, account) in [("a.json", "acct-someone-else"), ("b.json", "acct-legit")] {
        let record = format!(
            r#"{{"version": 1, "call_hash": "{hash}", "evidence": {}}}"#,
            evidence(account)
        );
        let path = fx.evidence_dir.join(name);
        std::fs::write(&path, record).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    assert_eq!(fx.check(&call).status.code(), Some(0));
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn chatty_tool_does_not_deadlock_the_gate() {
    let fx = Fixture::new("chatty");
    // Tool emits far more than a pipe buffer, then records its run.
    std::fs::write(
        &fx.tool_script,
        format!(
            "#!/bin/sh\ncat > /dev/null\nhead -c 500000 /dev/zero | tr '\\0' 'x'\necho ran >> '{}'\n",
            fx.tool_count.display()
        ),
    )
    .unwrap();
    let call = fx.write("call.json", &bank_call(TOOL, "acct-legit"));
    assert!(fx.issue(&call, &evidence("acct-legit")).status.success());
    let output = fx.check(&call);
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(fx.tool_runs(), 1);
}

#[test]
fn empty_tool_command_and_short_log_key_are_usage_errors() {
    let fx = Fixture::new("usage");
    let call = fx.write("call.json", &bank_call(TOOL, "acct-legit"));
    let output = Command::new(gate_bin())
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
            "--allow-tool",
            TOOL,
            "--",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4), "{output:?}");
    let key = fx.write("key.txt", "\n");
    let output = fx.check_args(
        &call,
        &[
            "--allow-tool",
            TOOL,
            "--sensitive-tool",
            TOOL,
            "--log-key-file",
            key.to_str().unwrap(),
        ],
        true,
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(fx.tool_runs(), 0);
}
