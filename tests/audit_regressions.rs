//! Regression tests from the adversarial audit.
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_ondo-patch");
const NOW: &str = "2026-12-24T12:00:00Z";
const RULE: &str = include_str!("../examples/rule.json");
const AFTER: &str = include_str!("../examples/toolcall-after.json");

struct Dir(PathBuf);
impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("ondo-audit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(p.join("examples")).unwrap();
        Dir(p)
    }
    fn write(&self, name: &str, body: &str) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, body).unwrap();
        p
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, args: &[&str]) -> i32 {
    Command::new(BIN)
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .output()
        .unwrap()
        .status
        .code()
        .unwrap_or(-1)
}

fn check(dir: &Dir, rule: &str, call: &str) -> i32 {
    dir.write("rule.json", rule);
    dir.write("call.json", call);
    run(
        &dir.0,
        &[
            "check",
            "--rule",
            "rule.json",
            "--call",
            "call.json",
            "--now",
            NOW,
        ],
    )
}

fn candidate(dir: &Dir) {
    dir.write("c.json", include_str!("../examples/correction.json"));
    assert_eq!(
        run(
            &dir.0,
            &[
                "compile",
                "--in",
                "c.json",
                "--out",
                "cand.json",
                "--now",
                NOW
            ]
        ),
        0
    );
}

#[test]
fn bound_value_must_match_exactly() {
    let dir = Dir::new("bind");
    assert_eq!(check(&dir, RULE, AFTER), 0);
    for other in ["ACCT-redacted-new", " acct-redacted-new "] {
        let call = AFTER.replace(
            r#""bound_value": "acct-redacted-new""#,
            &format!(r#""bound_value": "{other}""#),
        );
        assert_eq!(check(&dir, RULE, &call), 3, "{other:?}");
    }
}

#[test]
fn blank_looking_artifact_id_never_allows() {
    let dir = Dir::new("blank");
    for c in ['\u{3164}', '\u{2800}', '\u{e0100}'] {
        let call = AFTER.replace("call-log-2026-12-24-001", &c.to_string());
        assert_ne!(check(&dir, RULE, &call), 0, "U+{:04X}", c as u32);
    }
}

#[test]
fn extreme_exponent_neither_allows_nor_panics() {
    let dir = Dir::new("exp");
    let rule = r#"{"version":1,"id":"small","status":"approved","tool":"t","scope_fields":[],
      "match":[{"path":"args.amount","op":"lt","value":100}],"action":{"type":"forbid"},
      "created_at":"2026-12-24T09:00:00Z","expires_at":"2027-01-01T00:00:00Z",
      "proposed_by":"a","approver":"b","approved_at":"2026-12-24T10:00:00Z"}"#;
    for n in ["0.001e-9223372036854775808", "1e-9223372036854775808"] {
        let call = format!(r#"{{"tool":"t","args":{{"amount":{n}}}}}"#);
        assert_eq!(check(&dir, rule, &call), 3, "{n}");
    }
}

#[test]
fn successful_revoke_is_never_undone_by_concurrent_approve() {
    let dir = Dir::new("race");
    candidate(&dir);
    for _ in 0..60 {
        std::fs::copy(dir.0.join("cand.json"), dir.0.join("r.json")).unwrap();
        let spawn = |args: &[&str]| {
            Command::new(BIN)
                .args(args)
                .current_dir(&dir.0)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut revoke = spawn(&[
            "revoke", "--rule", "r.json", "--by", "sec", "--reason", "bad", "--now", NOW,
        ]);
        let mut approve = spawn(&[
            "approve",
            "--rule",
            "r.json",
            "--approver",
            "ops",
            "--now",
            NOW,
        ]);
        let revoked = revoke.wait().unwrap().success();
        approve.wait().unwrap();
        let text = std::fs::read_to_string(dir.0.join("r.json")).unwrap();
        assert!(revoked, "revoke must succeed in either order");
        assert!(text.contains(r#""status": "revoked""#), "revocation lost");
        assert!(!dir.0.join("r.json.lock").exists(), "stale lock");
    }
}

#[test]
fn stdin_rule_without_out_does_not_write_a_file_named_dash() {
    let dir = Dir::new("dash");
    candidate(&dir);
    dir.write("-", "keep me");
    let status = Command::new(BIN)
        .args(["approve", "--rule", "-", "--approver", "ops", "--now", NOW])
        .current_dir(&dir.0)
        .stdin(std::fs::File::open(dir.0.join("cand.json")).unwrap())
        .output()
        .unwrap()
        .status;
    assert_eq!(status.code(), Some(4));
    assert_eq!(std::fs::read_to_string(dir.0.join("-")).unwrap(), "keep me");
}

/// The quick start must not depend on the day it is run: every step that
/// reads the clock is pinned, and the printed flow really ends in ALLOW.
#[test]
fn readme_quickstart_is_date_independent() {
    let dir = Dir::new("readme");
    for (name, body) in [
        (
            "correction.json",
            include_str!("../examples/correction.json"),
        ),
        (
            "toolcall-before.json",
            include_str!("../examples/toolcall-before.json"),
        ),
        ("toolcall-after.json", AFTER),
    ] {
        dir.write(&format!("examples/{name}"), body);
    }
    let readme = include_str!("../README.md");
    let section =
        &readme[readme.find("## Quick start").unwrap()..readme.find("## Decisions").unwrap()];
    let mut codes = Vec::new();
    for line in section.lines() {
        let Some(command) = line.strip_prefix("$ ondo-patch ") else {
            continue;
        };
        assert!(command.contains("--now"), "unpinned step: {command}");
        codes.push(run(&dir.0, &command.split_whitespace().collect::<Vec<_>>()));
    }
    assert_eq!(codes, [0, 0, 2, 0]);
}

#[test]
fn vendor_binding_must_match_exactly_too() {
    let dir = Dir::new("vendor-bind");
    // Scope folds case, so an uppercase vendor id stays in scope; the
    // evidence binding must still match byte for byte and fail closed.
    // First occurrence is args.vendor_id; evidence keeps the lowercase id.
    let call = AFTER.replacen(
        r#""vendor_id": "vendor-123","#,
        r#""vendor_id": "VENDOR-123","#,
        1,
    );
    assert_eq!(check(&dir, RULE, &call), 3);
}

#[test]
fn template_label_cannot_be_satisfied_from_caller_args() {
    let text = include_str!("../examples/rule.json");
    for field in ["artifact_id", "issuer", "verified_at"] {
        let moved = text.replace(
            &format!("evidence.verification.{field}"),
            &format!("args.{field}"),
        );
        // Candidate form, so only the template check can reject it.
        let mut doc = ondo_patch::json::parse(&moved).unwrap();
        if let ondo_patch::json::Value::Object(entries) = &mut doc {
            entries.retain(|(k, _)| {
                !matches!(k.as_str(), "approver" | "approved_at" | "approved_hash")
            });
            for (k, v) in entries.iter_mut() {
                if k == "status" {
                    *v = ondo_patch::json::Value::String("candidate".into());
                }
            }
        }
        let error = ondo_patch::document::parse_rule(&doc).unwrap_err();
        assert_eq!(error.code, "invalid_rule", "{field}");
    }
}
