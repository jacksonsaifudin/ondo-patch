//! Regressions for the second adversarial audit. Every test here
//! fails against the code as audited. Unix only, like the mock tool.
#![cfg(unix)]

use ondo_gate::find_evidence;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const NOW: &str = "2026-12-24T12:00:00Z";
const TOOL: &str = "vendor_payment.update_bank_account";
const RULE: &str = include_str!("../../examples/rule.json");
const EVIDENCE: &str = include_str!("../examples/evidence.json");
const GATE: &str = env!("CARGO_BIN_EXE_ondo-gate");

struct Fx(PathBuf);

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn call(account: &str, source: &str, extra: &str) -> String {
    format!(
        r#"{{"tool":"{TOOL}","args":{{"vendor_id":"vendor-123","change_type":"bank_account","source":"{source}","new_account_ref":"{account}"{extra}}}}}"#
    )
}

fn evidence(account: &str) -> String {
    EVIDENCE.replace("acct-redacted-new", account)
}

impl Fx {
    fn new(name: &str) -> Fx {
        let root = std::env::temp_dir().join(format!("ondo-r2-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("ev")).unwrap();
        std::fs::set_permissions(root.join("ev"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let fx = Fx(root);
        fx.write("rule.json", RULE);
        let out = Command::new(GATE)
            .current_dir(&fx.0)
            .args(["manifest", "--rule", "rule.json", "--out", "m.json"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        fx.tool("echo ran >> count");
        fx
    }

    fn write(&self, name: &str, text: &str) -> String {
        std::fs::write(self.0.join(name), text).unwrap();
        name.to_string()
    }

    fn tool(&self, body: &str) {
        self.write("tool.sh", &format!("#!/bin/sh\ncat > stdin\n{body}\n"));
        std::fs::set_permissions(
            self.0.join("tool.sh"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }

    fn runs(&self) -> usize {
        std::fs::read_to_string(self.0.join("count"))
            .map(|t| t.lines().count())
            .unwrap_or(0)
    }

    fn command(&self, call: &str, log: &str, extra: &[&str], live: bool) -> Command {
        let file = self.write("call.json", call);
        let mut c = Command::new(GATE);
        c.current_dir(&self.0)
            .args(["check", "--rule", "rule.json", "--manifest", "m.json"])
            .args(["--call", &file, "--evidence-dir", "ev", "--queue-dir", "q"])
            .args(["--log", log, "--now", NOW, "--allow-tool", TOOL])
            .args(extra);
        if live {
            c.args(["--", "./tool.sh"]);
        }
        c
    }

    fn check(&self, call: &str) -> Output {
        self.command(call, "log", &[], true).output().unwrap()
    }

    fn issue_command(&self, call: &str, evidence: &str, tag: &str) -> Command {
        let c_file = self.write(&format!("{tag}-call.json"), call);
        let e_file = self.write(&format!("{tag}-ev.json"), evidence);
        let mut c = Command::new(GATE);
        c.current_dir(&self.0)
            .args(["issue", "--call", &c_file, "--evidence", &e_file])
            .args(["--evidence-dir", "ev", "--now", NOW]);
        c
    }

    fn issue(&self, call: &str, evidence: &str) -> Output {
        self.issue_command(call, evidence, "i").output().unwrap()
    }
}

fn text(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn p1_dry_run_allow_is_not_exit_zero() {
    let fx = Fx::new("p1");
    let c = call("acct-a", "email", "");
    assert!(fx.issue(&c, &evidence("acct-a")).status.success());
    let dry = fx.command(&c, "log", &[], false).output().unwrap();
    assert_eq!(dry.status.code(), Some(6), "{dry:?}");
}

#[test]
fn p2_unmatched_call_blocks_unless_opted_out() {
    let fx = Fx::new("p2");
    let c = call("acct-a", "portal", "");
    assert_eq!(fx.check(&c).status.code(), Some(3));
    assert_eq!(fx.runs(), 0);
    let open = fx
        .command(&c, "log", &["--allow-unmatched", TOOL], true)
        .output()
        .unwrap();
    assert_eq!(open.status.code(), Some(0), "{open:?}");
    assert_eq!(fx.runs(), 1);
}

#[test]
fn p3_parallel_issue_files_one_record() {
    for round in 0..15 {
        let fx = Fx::new(&format!("p3-{round}"));
        let c = call("acct-a", "email", "");
        let children: Vec<_> = (0..8)
            .map(|i| {
                fx.issue_command(&c, &evidence("acct-a"), &format!("t{i}"))
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for mut child in children {
            child.wait().unwrap();
        }
        let records = std::fs::read_dir(fx.0.join("ev"))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|x| x == "json")
            })
            .count();
        assert_eq!(records, 1, "round {round}");
    }
}

#[test]
fn p4_spent_verification_cannot_be_spent_again() {
    let fx = Fx::new("p4");
    let c = call("acct-a", "email", "");
    assert!(fx.issue(&c, &evidence("acct-a")).status.success());
    assert_eq!(fx.check(&c).status.code(), Some(0));
    assert!(!fx.issue(&c, &evidence("acct-a")).status.success());

    // A record filed straight into the store is refused too.
    let used = std::fs::read_dir(fx.0.join("ev/.used"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::copy(used, fx.0.join("ev/copy.json")).unwrap();
    assert_eq!(fx.check(&c).status.code(), Some(2));
    assert_eq!(fx.runs(), 1);
    std::fs::remove_file(fx.0.join("ev/copy.json")).unwrap();

    // A genuinely new verification of the same payment still works.
    let fresh = evidence("acct-a").replace("-001", "-002");
    assert!(fx.issue(&c, &fresh).status.success());
    assert_eq!(fx.check(&c).status.code(), Some(0));
    assert_eq!(fx.runs(), 2);
}

#[test]
fn p5_chatty_tool_finishes() {
    let fx = Fx::new("p5");
    let c = call("acct-a", "email", "");
    fx.tool("head -c 3000000 /dev/zero || exit 1\nhead -c 3000000 /dev/zero >&2 || exit 1\necho ran >> count");
    assert!(fx.issue(&c, &evidence("acct-a")).status.success());
    assert_eq!(fx.check(&c).status.code(), Some(0));
    assert_eq!(fx.runs(), 1);
}

#[test]
fn p6_background_child_cannot_hang_the_gate() {
    let fx = Fx::new("p6");
    let c = call("acct-a", "email", "");
    fx.tool("sleep 20 &\nexit 0");
    assert!(fx.issue(&c, &evidence("acct-a")).status.success());
    let started = Instant::now();
    assert_eq!(fx.check(&c).status.code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn p7_concurrent_claims_do_not_break_the_scan() {
    let fx = Fx::new("p7");
    assert!(fx
        .issue(&call("seed", "email", ""), &evidence("seed"))
        .status
        .success());
    let store = fx.0.join("ev");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let churn = {
        let (store, stop) = (store.clone(), stop.clone());
        let record = std::fs::read_dir(&store)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().is_some_and(|x| x == "json"))
            .map(|p| std::fs::read_to_string(p).unwrap())
            .unwrap();
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                for i in 0..50 {
                    let p = store.join(format!("c{i}.json"));
                    std::fs::write(store.join("tmp"), &record).unwrap();
                    std::fs::set_permissions(
                        store.join("tmp"),
                        std::fs::Permissions::from_mode(0o600),
                    )
                    .unwrap();
                    std::fs::rename(store.join("tmp"), &p).unwrap();
                }
                for i in 0..50 {
                    let _ = std::fs::remove_file(store.join(format!("c{i}.json")));
                }
            }
        })
    };
    let wanted = format!("sha256:{}", "0".repeat(64));
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut failure = None;
    while Instant::now() < deadline && failure.is_none() {
        failure = find_evidence(&store, &wanted).err();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    churn.join().unwrap();
    assert!(failure.is_none(), "{failure:?}");
}

#[test]
fn p8_args_only_requirement_needs_no_evidence() {
    let fx = Fx::new("p8");
    // Re-approve a hand-written rule whose requirement reads args only.
    let mut rule = ondo_patch::json::parse(RULE).unwrap();
    use ondo_patch::json::Value;
    if let Value::Object(entries) = &mut rule {
        entries.retain(|(k, _)| {
            !matches!(
                k.as_str(),
                "approver" | "approved_at" | "approved_hash" | "template" | "status" | "action"
            )
        });
        entries.push(("status".into(), Value::String("candidate".into())));
        entries.push((
            "action".into(),
            ondo_patch::json::parse(
                r#"{"type":"require","requirements":[{"path":"args.amount","op":"lte","value":100}]}"#,
            )
            .unwrap(),
        ));
    }
    let at = ondo_patch::time::parse_utc("2026-12-24T10:00:00Z").unwrap();
    let approved = ondo_patch::compile::approve_rule(&rule, "ops-lead", at).unwrap();
    fx.write("rule.json", &ondo_patch::json::to_pretty(&approved));
    let out = Command::new(GATE)
        .current_dir(&fx.0)
        .args([
            "manifest",
            "--rule",
            "rule.json",
            "--out",
            "m.json",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let out = fx.check(&call("acct-a", "email", r#","amount":50"#));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(fx.runs(), 1);
}

#[test]
fn p9_tool_failure_is_logged() {
    let fx = Fx::new("p9");
    let c = call("acct-a", "email", "");
    fx.tool("exit 1");
    assert!(fx.issue(&c, &evidence("acct-a")).status.success());
    assert_eq!(fx.check(&c).status.code(), Some(5));
    let log = std::fs::read_to_string(fx.0.join("log")).unwrap();
    let last = log.lines().last().unwrap();
    assert!(
        last.contains("tool_failed") && last.contains(r#""tool_exit":1"#),
        "{log}"
    );
}

#[test]
fn p10_unreadable_record_is_never_filed() {
    let fx = Fx::new("p10");
    let deep = format!(
        r#"{{"n":{}{}}}"#,
        "{\"n\":".repeat(31) + "{}",
        "}".repeat(31)
    );
    assert!(!fx.issue(&call("deep", "email", ""), &deep).status.success());
    let other = fx.check(&call("other", "email", ""));
    assert!(
        !text(&other).contains("invalid_evidence_record"),
        "{other:?}"
    );
}

#[test]
fn p12_exponent_spelling_is_refused() {
    let fx = Fx::new("p12");
    let c = call("acct-a", "email", r#","amount":500100e-2"#);
    let out = fx.check(&c);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(text(&out).contains("invalid_call"));
}

#[test]
fn p13_log_inside_store_is_caught_under_any_spelling() {
    let fx = Fx::new("p13");
    let out = fx
        .command(
            &call("acct-a", "email", ""),
            "./ev/decisions.json",
            &[],
            true,
        )
        .output()
        .unwrap();
    assert!(text(&out).contains("gate_misconfigured"), "{out:?}");
    assert!(!fx.0.join("ev/decisions.json").exists());
}

#[test]
fn p14_executed_approval_leaves_the_queue() {
    let fx = Fx::new("p14");
    let c = call("acct-a", "email", "");
    assert_eq!(fx.check(&c).status.code(), Some(2));
    assert!(fx.issue(&c, &evidence("acct-a")).status.success());
    assert_eq!(fx.check(&c).status.code(), Some(0));
    assert_eq!(std::fs::read_dir(fx.0.join("q")).unwrap().count(), 0);
}
