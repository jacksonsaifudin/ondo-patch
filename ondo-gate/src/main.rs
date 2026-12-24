//! Command-line entry point. See `ondo-gate --help`.

use ondo_gate::{
    issue_evidence, manifest_value, parse_manifest, process, strip_agent_call, GateConfig,
};
use ondo_patch::document::parse_rule_document;
use ondo_patch::io::{read_bounded, write_atomic_owner_only};
use ondo_patch::json::{self, Error, Value};
use ondo_patch::time::{now_epoch, parse_utc};
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "\
ondo-gate — gate between an agent and its tools.

USAGE:
  ondo-gate check --rule <rules.json> [--rule <more.json> ...]
      --manifest <manifest.json> --call <call.json>
      --evidence-dir <dir> --queue-dir <dir> --log <file>
      --allow-tool <tool> [--allow-tool <tool> ...]
      [--sensitive-tool <tool> ...] [--allow-unmatched <tool> ...]
      [--log-key-file <file>] [--now <ts>] [--agent-output]
      [-- <tool command> [args...]]
  ondo-gate manifest --rule <rules.json> [--rule <more.json> ...] --out <manifest.json> [--force]
  ondo-gate issue --call <call.json> --evidence <evidence.json> --evidence-dir <dir> [--now <ts>]
  ondo-gate hash-call --call <call.json>

check strips any evidence/context/actor the agent supplied, attaches
single-use evidence from the store bound to the exact call hash, and
judges with the rules. ALLOW forwards the stripped call (JSON on
stdin, ONDO_IDEMPOTENCY_KEY in the environment) to the tool command;
REQUIRE parks the exact call in the queue directory; BLOCK refuses.
Without a tool command, check is a dry run: a probe that spends no
evidence, so a would-be ALLOW exits 6 and must not be acted on.
--allow-tool is mandatory: tools not listed never pass. A call no
rule matches is BLOCK unless its tool is given with
--allow-unmatched. A --sensitive-tool must be allowlisted and
covered by a rule, or the gate refuses as misconfigured.

The manifest lists the approved rule ids and approval hashes the
gate trusts; keep it with the gate configuration, where the agent
cannot write. issue and manifest are operator commands: the agent
must not be able to run them or write the evidence store.

EXIT CODES:
  0  ALLOW and the tool ran successfully
  2  REQUIRE (queued for evidence/approval)
  3  BLOCK (including malformed input: the gate fails closed)
  4  invalid input or usage for manifest/issue/hash-call
  5  file input/output error, or the tool ran and failed
  6  dry run that would ALLOW: not an authorization
";

#[derive(Default)]
struct Args {
    rules: Vec<String>,
    manifest: Option<String>,
    call: Option<String>,
    evidence: Option<String>,
    evidence_dir: Option<String>,
    queue_dir: Option<String>,
    log: Option<String>,
    log_key_file: Option<String>,
    out: Option<String>,
    now: Option<String>,
    sensitive_tools: Vec<String>,
    allowed_tools: Vec<String>,
    unmatched_ok_tools: Vec<String>,
    agent_output: bool,
    force: bool,
    tool_command: Vec<String>,
}

fn out(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout().lock(), "{text}");
}

fn err_out(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr().lock(), "{text}");
}

fn usage_error(message: &str) -> Error {
    Error::new("usage", format!("{message}\n\n{HELP}"))
}

fn parse_args(command: &str, rest: &[String]) -> Result<Args, Error> {
    let mut args = Args::default();
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        if flag == "--" {
            if command != "check" {
                return Err(usage_error("a tool command is only valid for check"));
            }
            args.tool_command = rest[i + 1..].to_vec();
            if args.tool_command.is_empty() || args.tool_command[0].is_empty() {
                return Err(usage_error(
                    "'--' must be followed by a tool command; omit it for a dry run",
                ));
            }
            break;
        }
        let allowed: &[&str] = match command {
            "check" => &[
                "--rule",
                "--manifest",
                "--call",
                "--evidence-dir",
                "--queue-dir",
                "--log",
                "--log-key-file",
                "--now",
                "--sensitive-tool",
                "--allow-tool",
                "--allow-unmatched",
                "--agent-output",
            ],
            "manifest" => &["--rule", "--out", "--force"],
            "issue" => &["--call", "--evidence", "--evidence-dir", "--now"],
            _ => &["--call"],
        };
        if !allowed.contains(&flag) {
            return Err(usage_error("flag is not valid for this command"));
        }
        let take = |i: &mut usize| -> Result<String, Error> {
            *i += 1;
            rest.get(*i)
                .cloned()
                .ok_or_else(|| usage_error(&format!("flag {flag} needs a value")))
        };
        let set_once = |slot: &Option<String>| -> Result<(), Error> {
            if slot.is_some() {
                return Err(usage_error(&format!("flag {flag} was given twice")));
            }
            Ok(())
        };
        match flag {
            "--rule" => args.rules.push(take(&mut i)?),
            "--sensitive-tool" => args.sensitive_tools.push(take(&mut i)?),
            "--allow-tool" => args.allowed_tools.push(take(&mut i)?),
            "--allow-unmatched" => args.unmatched_ok_tools.push(take(&mut i)?),
            "--manifest" => {
                set_once(&args.manifest)?;
                args.manifest = Some(take(&mut i)?);
            }
            "--call" => {
                set_once(&args.call)?;
                args.call = Some(take(&mut i)?);
            }
            "--evidence" => {
                set_once(&args.evidence)?;
                args.evidence = Some(take(&mut i)?);
            }
            "--evidence-dir" => {
                set_once(&args.evidence_dir)?;
                args.evidence_dir = Some(take(&mut i)?);
            }
            "--queue-dir" => {
                set_once(&args.queue_dir)?;
                args.queue_dir = Some(take(&mut i)?);
            }
            "--log" => {
                set_once(&args.log)?;
                args.log = Some(take(&mut i)?);
            }
            "--log-key-file" => {
                set_once(&args.log_key_file)?;
                args.log_key_file = Some(take(&mut i)?);
            }
            "--out" => {
                set_once(&args.out)?;
                args.out = Some(take(&mut i)?);
            }
            "--now" => {
                set_once(&args.now)?;
                args.now = Some(take(&mut i)?);
            }
            "--agent-output" => {
                if args.agent_output {
                    return Err(usage_error("flag --agent-output was given twice"));
                }
                args.agent_output = true;
            }
            "--force" => {
                if args.force {
                    return Err(usage_error("flag --force was given twice"));
                }
                args.force = true;
            }
            _ => return Err(usage_error("unknown flag")),
        }
        i += 1;
    }
    Ok(args)
}

fn resolve_now(args: &Args) -> Result<i64, Error> {
    match &args.now {
        None => Ok(now_epoch()),
        Some(text) => parse_utc(text).ok_or_else(|| {
            Error::new(
                "invalid_timestamp",
                "--now must look like 2027-01-31T12:00:00Z",
            )
        }),
    }
}

fn read_json(path: &str) -> Result<Value, Error> {
    json::parse(&read_bounded(path)?)
}

fn load_rules(paths: &[String]) -> Result<Vec<ondo_patch::document::Rule>, Error> {
    let mut rules = Vec::new();
    for path in paths {
        rules.extend(parse_rule_document(&read_json(path)?)?);
        if rules.len() > 256 {
            return Err(Error::new("invalid_rule", "at most 256 rules"));
        }
    }
    if rules.len() > 256 {
        return Err(Error::new("invalid_rule", "at most 256 rules"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for rule in &rules {
        if seen.contains(&rule.id.as_str()) {
            return Err(Error::new("duplicate_rule_id", "rule ids must be unique"));
        }
        seen.push(rule.id.as_str());
    }
    Ok(rules)
}

fn print_error(error: &Error) {
    err_out(&format!("error: {error}"));
}

fn exit_for_error(error: &Error) -> u8 {
    match error.code {
        "io_error" | "output_exists" => 5,
        _ => 4,
    }
}

fn cmd_check(args: &Args) -> u8 {
    let run = || -> Result<(ondo_gate::GateOutcome, bool), Error> {
        if args.rules.is_empty() {
            return Err(usage_error("check needs at least one --rule"));
        }
        let manifest_path = args
            .manifest
            .as_deref()
            .ok_or_else(|| usage_error("check needs --manifest <manifest.json>"))?;
        let call_path = args
            .call
            .as_deref()
            .ok_or_else(|| usage_error("check needs --call <call.json>"))?;
        let evidence_dir = args
            .evidence_dir
            .as_deref()
            .ok_or_else(|| usage_error("check needs --evidence-dir <dir>"))?;
        let queue_dir = args
            .queue_dir
            .as_deref()
            .ok_or_else(|| usage_error("check needs --queue-dir <dir>"))?;
        let log_path = args
            .log
            .as_deref()
            .ok_or_else(|| usage_error("check needs --log <file>"))?;
        // Configuration failures are operator errors, reported before
        // any call is judged; call/rule/store failures inside process
        // fail closed as BLOCK.
        let rules = load_rules(&args.rules)?;
        let manifest = parse_manifest(&read_json(manifest_path)?)?;
        let log_key = match &args.log_key_file {
            None => None,
            Some(path) => {
                let text = read_bounded(path)?;
                let key = text.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
                if key.len() < 16 {
                    return Err(Error::new(
                        "invalid_log_key",
                        "log key file must hold at least 16 bytes",
                    ));
                }
                Some(key)
            }
        };
        let config = GateConfig {
            evidence_dir: PathBuf::from(evidence_dir),
            queue_dir: PathBuf::from(queue_dir),
            log_path: PathBuf::from(log_path),
            log_key,
            sensitive_tools: args.sensitive_tools.clone(),
            allowed_tools: args.allowed_tools.clone(),
            unmatched_ok_tools: args.unmatched_ok_tools.clone(),
            tool_command: if args.tool_command.is_empty() {
                None
            } else {
                Some(args.tool_command.clone())
            },
            tool_timeout_seconds: 30,
        };
        let now = resolve_now(args)?;
        let call_doc = read_json(call_path)?;
        Ok((
            process(&call_doc, &rules, Some(&manifest), &config, now),
            true,
        ))
    };
    match run() {
        Ok((outcome, _)) => {
            if args.agent_output {
                out(&json::to_compact(&outcome.to_agent_value()));
            } else {
                out(&json::to_pretty(&outcome.to_value()));
            }
            match outcome.decision {
                ondo_patch::eval::Decision::Allow => {
                    if outcome.dry_run {
                        6
                    } else if outcome.tool_exit != Some(0) {
                        5
                    } else {
                        0
                    }
                }
                ondo_patch::eval::Decision::Require => 2,
                ondo_patch::eval::Decision::Block => 3,
            }
        }
        Err(error) => {
            // A gate that cannot even load its configuration refuses:
            // BLOCK, never a shrug the wrapper might read as success.
            if error.code == "usage" {
                print_error(&error);
                4
            } else {
                // Even a call that cannot be parsed leaves an audit
                // line, when the log path is known.
                if let Some(log_path) = &args.log {
                    let line = Value::Object(vec![
                        (
                            "at".to_string(),
                            Value::String(ondo_patch::time::format_utc(
                                resolve_now(args).unwrap_or_else(|_| ondo_patch::time::now_epoch()),
                            )),
                        ),
                        ("call_id".to_string(), Value::String("-".to_string())),
                        ("tool".to_string(), Value::String("-".to_string())),
                        ("decision".to_string(), Value::String("BLOCK".to_string())),
                        (
                            "reasons".to_string(),
                            Value::Array(vec![Value::String(format!("-:{}", error.code))]),
                        ),
                        ("evidence_consumed".to_string(), Value::Bool(false)),
                        ("queued".to_string(), Value::Bool(false)),
                        ("tool_ran".to_string(), Value::Bool(false)),
                    ]);
                    use std::io::Write;
                    let mut options = std::fs::OpenOptions::new();
                    options.create(true).append(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        options.mode(0o600);
                    }
                    if std::fs::symlink_metadata(log_path)
                        .map(|m| !m.file_type().is_symlink())
                        .unwrap_or(true)
                    {
                        if let Ok(mut file) = options.open(log_path) {
                            let _ =
                                file.write_all(format!("{}\n", json::to_compact(&line)).as_bytes());
                            let _ = file.sync_all();
                        }
                    }
                }
                let doc = Value::Object(vec![
                    ("decision".to_string(), Value::String("BLOCK".to_string())),
                    ("error".to_string(), Value::String(error.code.to_string())),
                ]);
                out(&json::to_compact(&doc));
                3
            }
        }
    }
}

fn cmd_manifest(args: &Args) -> u8 {
    let run = || -> Result<String, Error> {
        if args.rules.is_empty() {
            return Err(usage_error("manifest needs at least one --rule"));
        }
        let out_path = args
            .out
            .as_deref()
            .ok_or_else(|| usage_error("manifest needs --out <manifest.json>"))?;
        if out_path == "-" {
            return Err(usage_error("--out must be a file path, not '-'"));
        }
        let rules = load_rules(&args.rules)?;
        let manifest = manifest_value(&rules)?;
        write_atomic_owner_only(
            out_path,
            &format!("{}\n", json::to_pretty(&manifest)),
            args.force,
        )?;
        Ok(out_path.to_string())
    };
    match run() {
        Ok(path) => {
            out(&format!("manifest -> {path}"));
            0
        }
        Err(error) => {
            print_error(&error);
            exit_for_error(&error)
        }
    }
}

fn cmd_issue(args: &Args) -> u8 {
    let run = || -> Result<PathBuf, Error> {
        let call_path = args
            .call
            .as_deref()
            .ok_or_else(|| usage_error("issue needs --call <call.json>"))?;
        let evidence_path = args
            .evidence
            .as_deref()
            .ok_or_else(|| usage_error("issue needs --evidence <evidence.json>"))?;
        let evidence_dir = args
            .evidence_dir
            .as_deref()
            .ok_or_else(|| usage_error("issue needs --evidence-dir <dir>"))?;
        let call = strip_agent_call(&read_json(call_path)?)?;
        let evidence = read_json(evidence_path)?;
        issue_evidence(
            &PathBuf::from(evidence_dir),
            &call,
            &evidence,
            resolve_now(args)?,
        )
    };
    match run() {
        Ok(path) => {
            out(&format!("evidence issued -> {}", path.display()));
            0
        }
        Err(error) => {
            print_error(&error);
            exit_for_error(&error)
        }
    }
}

fn cmd_hash_call(args: &Args) -> u8 {
    let run = || -> Result<String, Error> {
        let call_path = args
            .call
            .as_deref()
            .ok_or_else(|| usage_error("hash-call needs --call <call.json>"))?;
        Ok(strip_agent_call(&read_json(call_path)?)?.hash)
    };
    match run() {
        Ok(hash) => {
            out(&hash);
            0
        }
        Err(error) => {
            print_error(&error);
            exit_for_error(&error)
        }
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = match std::env::args_os()
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<String>, _>>()
    {
        Ok(argv) => argv,
        Err(_) => {
            err_out("error: usage: arguments must be valid UTF-8");
            return ExitCode::from(4);
        }
    };
    let command = argv.get(1).map(String::as_str).unwrap_or("--help");
    let code = match command {
        "--help" | "-h" | "help" => {
            if argv.len() > 2 {
                print_error(&usage_error("--help takes no further arguments"));
                4
            } else {
                out(HELP);
                0
            }
        }
        "--version" | "-V" | "version" => {
            if argv.len() > 2 {
                print_error(&usage_error("--version takes no further arguments"));
                4
            } else {
                out(&format!("ondo-gate {}", env!("CARGO_PKG_VERSION")));
                0
            }
        }
        "check" | "manifest" | "issue" | "hash-call" => match parse_args(command, &argv[2..]) {
            Ok(args) => match command {
                "check" => cmd_check(&args),
                "manifest" => cmd_manifest(&args),
                "issue" => cmd_issue(&args),
                _ => cmd_hash_call(&args),
            },
            Err(error) => {
                print_error(&error);
                4
            }
        },
        _ => {
            print_error(&usage_error("unknown command"));
            4
        }
    };
    ExitCode::from(code)
}
