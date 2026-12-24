//! Command-line entry point. See `ondo-patch --help`.

use ondo_patch::compile::{approve_rule, compile_correction, revoke_rule};
use ondo_patch::demo;
use ondo_patch::document::{parse_rule_document, parse_tool_call, Rule};
use ondo_patch::eval::{blocked_for_input_checked, evaluate};
use ondo_patch::io::{lock_rule, read_bounded, write_atomic_owner_only};
use ondo_patch::json::{self, Error, Value};
use ondo_patch::time::{now_epoch, parse_utc};
use std::process::ExitCode;

const EXIT_OK: u8 = 0;
const EXIT_BLOCK: u8 = 3;
const EXIT_INVALID: u8 = 4;
const EXIT_IO: u8 = 5;

const HELP: &str = "\
ondo-patch — compile one human correction into a deterministic rule
checked before a tool call runs.

USAGE:
  ondo-patch demo [--format text|json]
  ondo-patch compile --in <correction.json> --out <rule.json> [--now <ts>] [--force]
  ondo-patch approve --rule <rule.json> --approver <name> [--out <rule.json>] [--now <ts>] [--force]
  ondo-patch revoke --rule <rule.json> --by <name> --reason <code> [--out <rule.json>] [--now <ts>] [--force]
  ondo-patch validate --rule <rule.json> [--rule <more.json> ...] [--format text|json]
  ondo-patch check --rule <rule.json> [--rule <more.json> ...] --call <call.json> [--now <ts>] [--format text|json]

Input paths may be '-' for standard input. Timestamps look like
2027-01-31T12:00:00Z. Written files are atomic and mode 0600;
existing outputs need --force (approve/revoke default to rewriting
the rule file in place).

EXIT CODES:
  0  success, or check decided ALLOW
  2  check decided REQUIRE (evidence, approval, or re-approval needed)
  3  check decided BLOCK (including malformed rules or calls: checking
     fails closed)
  4  invalid input or usage for compile/approve/revoke/validate
  5  file input/output error

A correction compiles to a candidate rule. A candidate never silently
allows a matched call: it returns REQUIRE until a named approver
approves it. Approved rules expire; an expired require-rule returns
REQUIRE and an expired forbid stays BLOCK. Revoked rules stop
interfering once the revocation time arrives. A call document
cannot carry the time it is judged at.
";

#[derive(Default)]
struct Args {
    rules: Vec<String>,
    input: Option<String>,
    output: Option<String>,
    call: Option<String>,
    approver: Option<String>,
    by: Option<String>,
    reason: Option<String>,
    now: Option<String>,
    format: String,
    format_seen: bool,
    force: bool,
}

fn out(text: &str) {
    use std::io::Write;
    let mut stdout = std::io::stdout().lock();
    // A closed pipe (for example `demo | head -c0`) is not a crash.
    let _ = writeln!(stdout, "{text}");
}

fn err_out(text: &str) {
    use std::io::Write;
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{text}");
}

fn usage_error(message: &str) -> Error {
    Error::new("usage", format!("{message}\n\n{HELP}"))
}

fn parse_args(rest: &[String]) -> Result<Args, Error> {
    let mut args = Args {
        format: "text".to_string(),
        ..Args::default()
    };
    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let mut take_value = |args: &Args| -> Result<String, Error> {
            let _ = args;
            i += 1;
            rest.get(i)
                .cloned()
                .ok_or_else(|| usage_error(&format!("flag {flag} needs a value")))
        };
        // A repeated singleton flag is a wrapper bug, not a choice:
        // the last value must never silently replace the call, rule
        // output, approver, or time that was asked for first.
        let set_once = |slot: &mut Option<String>, flag: &str| -> Result<(), Error> {
            if slot.is_some() {
                return Err(usage_error(&format!("flag {flag} was given twice")));
            }
            Ok(())
        };
        match flag {
            "--rule" => {
                let value = take_value(&args)?;
                args.rules.push(value);
            }
            "--in" => {
                set_once(&mut args.input, flag)?;
                args.input = Some(take_value(&args)?);
            }
            "--out" => {
                set_once(&mut args.output, flag)?;
                args.output = Some(take_value(&args)?);
            }
            "--call" => {
                set_once(&mut args.call, flag)?;
                args.call = Some(take_value(&args)?);
            }
            "--approver" => {
                set_once(&mut args.approver, flag)?;
                args.approver = Some(take_value(&args)?);
            }
            "--by" => {
                set_once(&mut args.by, flag)?;
                args.by = Some(take_value(&args)?);
            }
            "--reason" => {
                set_once(&mut args.reason, flag)?;
                args.reason = Some(take_value(&args)?);
            }
            "--now" => {
                set_once(&mut args.now, flag)?;
                args.now = Some(take_value(&args)?);
            }
            "--format" => {
                if args.format_seen {
                    return Err(usage_error("flag --format was given twice"));
                }
                args.format_seen = true;
                let value = take_value(&args)?;
                if value != "text" && value != "json" {
                    return Err(usage_error("--format must be text or json"));
                }
                args.format = value;
            }
            "--force" => {
                if args.force {
                    return Err(usage_error("flag --force was given twice"));
                }
                args.force = true;
            }
            other => {
                let _ = other;
                return Err(usage_error("unknown flag"));
            }
        }
        i += 1;
    }
    Ok(args)
}

fn validate_args_for(command: &str, args: &Args) -> Result<(), Error> {
    // A flag that does not belong to this command is a wrapper bug.
    // Ignoring it would let a misbuilt command line look successful
    // while doing something other than what was asked.
    let bad = |flag: &str| usage_error(&format!("flag {flag} does not belong to {command}"));
    let checks: &[(&str, bool)] = &[
        ("--rule", !args.rules.is_empty()),
        ("--in", args.input.is_some()),
        ("--out", args.output.is_some()),
        ("--call", args.call.is_some()),
        ("--approver", args.approver.is_some()),
        ("--by", args.by.is_some()),
        ("--reason", args.reason.is_some()),
        ("--now", args.now.is_some()),
        ("--format", args.format_seen),
        ("--force", args.force),
    ];
    let allowed: &[&str] = match command {
        "demo" => &["--format"],
        "compile" => &["--in", "--out", "--now", "--format", "--force"],
        "approve" => &[
            "--rule",
            "--approver",
            "--out",
            "--now",
            "--format",
            "--force",
        ],
        "revoke" => &[
            "--rule", "--by", "--reason", "--out", "--now", "--format", "--force",
        ],
        "validate" => &["--rule", "--format"],
        "check" => &["--rule", "--call", "--now", "--format"],
        _ => &[],
    };
    for (flag, present) in checks {
        if *present && !allowed.contains(flag) {
            return Err(bad(flag));
        }
    }
    if args.output.as_deref() == Some("-") {
        return Err(usage_error("--out must be a file path, not '-'"));
    }
    Ok(())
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
    let text = read_bounded(path)?;
    json::parse(&text)
}

fn print_error(error: &Error, format: &str) {
    if format == "json" {
        let doc = Value::Object(vec![
            ("error".to_string(), Value::String(error.code.to_string())),
            ("message".to_string(), Value::String(error.message.clone())),
        ]);
        err_out(&json::to_compact(&doc));
    } else {
        err_out(&format!("error: {error}"));
    }
}

fn exit_for_error(error: &Error) -> u8 {
    match error.code {
        "io_error" | "output_exists" => EXIT_IO,
        _ => EXIT_INVALID,
    }
}

fn write_rule_output(
    args: &Args,
    default_path: Option<&str>,
    doc: &Value,
) -> Result<String, Error> {
    let path = match (&args.output, default_path) {
        (Some(path), _) => path.clone(),
        (None, Some(path)) => path.to_string(),
        (None, None) => return Err(usage_error("this command needs --out <file>")),
    };
    // Rewriting the input file in place is the intended lifecycle step;
    // writing anywhere else over an existing file needs --force.
    let in_place = match default_path {
        Some(default) => {
            default == path
                || (std::fs::canonicalize(default).ok() == std::fs::canonicalize(&path).ok()
                    && std::fs::canonicalize(default).is_ok())
        }
        None => false,
    };
    if let Some(default) = default_path {
        let lock = format!("{default}.lock");
        if path == lock
            || (std::fs::canonicalize(&lock).is_ok()
                && std::fs::canonicalize(&lock).ok() == std::fs::canonicalize(&path).ok())
        {
            return Err(usage_error(
                "--out must not be the rule lock file; the lock would delete the output",
            ));
        }
    }
    let contents = format!("{}\n", json::to_pretty(doc));
    write_atomic_owner_only(&path, &contents, args.force || in_place)?;
    Ok(path)
}

fn load_rules(paths: &[String]) -> Result<Vec<Rule>, Error> {
    let mut rules = Vec::new();
    for path in paths {
        let doc = read_json(path)?;
        rules.extend(parse_rule_document(&doc)?);
        // Stop as soon as the cap is crossed instead of reading and
        // parsing every file named on the command line first.
        if rules.len() > 256 {
            return Err(Error::new(
                "invalid_rule",
                "a checked set may hold at most 256 rules",
            ));
        }
    }
    if rules.len() > 256 {
        return Err(Error::new(
            "invalid_rule",
            "a checked set may hold at most 256 rules",
        ));
    }
    let mut seen: Vec<&str> = Vec::new();
    for rule in &rules {
        if seen.contains(&rule.id.as_str()) {
            return Err(Error::new(
                "duplicate_rule_id",
                "two rules share the same id; ids must be unique in a checked set",
            ));
        }
        seen.push(rule.id.as_str());
    }
    Ok(rules)
}

fn cmd_demo(args: &Args) -> u8 {
    match demo::run_demo() {
        Ok(cases) => {
            if args.format == "json" {
                out(&json::to_pretty(&demo::demo_value(&cases)));
            } else {
                out(&demo::demo_text(&cases));
            }
            if cases.iter().all(|c| c.expected == c.outcome.decision) {
                EXIT_OK
            } else {
                EXIT_BLOCK
            }
        }
        Err(error) => {
            print_error(&error, &args.format);
            EXIT_IO
        }
    }
}

fn cmd_compile(args: &Args) -> u8 {
    let run = || -> Result<String, Error> {
        let input = args
            .input
            .as_deref()
            .ok_or_else(|| usage_error("compile needs --in <correction.json>"))?;
        if args.output.is_none() {
            return Err(usage_error("compile needs --out <rule.json>"));
        }
        let same_file = args.output.as_deref() == Some(input)
            || (std::fs::canonicalize(input).is_ok()
                && std::fs::canonicalize(input).ok()
                    == args
                        .output
                        .as_deref()
                        .and_then(|o| std::fs::canonicalize(o).ok()));
        if same_file {
            return Err(usage_error(
                "compile --out must differ from --in; the correction is not overwritten",
            ));
        }
        let now = resolve_now(args)?;
        let correction = read_json(input)?;
        let rule = compile_correction(&correction, now)?;
        write_rule_output(args, None, &rule)
    };
    match run() {
        Ok(path) => {
            if args.format == "json" {
                let doc = Value::Object(vec![
                    ("compiled".to_string(), Value::Bool(true)),
                    ("status".to_string(), Value::String("candidate".to_string())),
                    ("out".to_string(), Value::String(path)),
                ]);
                out(&json::to_compact(&doc));
            } else {
                out(&format!("compiled candidate rule -> {path}"));
                out(
                    "next: a named approver runs `ondo-patch approve` before it can allow anything",
                );
            }
            EXIT_OK
        }
        Err(error) => {
            print_error(&error, &args.format);
            exit_for_error(&error)
        }
    }
}

fn cmd_approve(args: &Args) -> u8 {
    let run = || -> Result<String, Error> {
        if args.rules.len() != 1 {
            return Err(usage_error("approve needs exactly one --rule <rule.json>"));
        }
        let approver = args
            .approver
            .as_deref()
            .ok_or_else(|| usage_error("approve needs --approver <name>"))?;
        let now = resolve_now(args)?;
        // "-" names standard input, not a file to rewrite.
        if args.rules[0] == "-" && args.output.is_none() {
            return Err(usage_error("--rule - needs --out <file>"));
        }
        let _lock = match args.rules[0].as_str() {
            "-" => None,
            path => Some(lock_rule(path)?),
        };
        let doc = read_json(&args.rules[0])?;
        if doc.as_object().is_none() {
            return Err(Error::new(
                "invalid_rule",
                "approve works on a file holding one rule object",
            ));
        }
        let approved = approve_rule(&doc, approver, now)?;
        write_rule_output(
            args,
            Some(args.rules[0].as_str()).filter(|p| *p != "-"),
            &approved,
        )
    };
    match run() {
        Ok(path) => {
            if args.format == "json" {
                let doc = Value::Object(vec![
                    ("approved".to_string(), Value::Bool(true)),
                    ("out".to_string(), Value::String(path)),
                ]);
                out(&json::to_compact(&doc));
            } else {
                out(&format!("approved -> {path}"));
            }
            EXIT_OK
        }
        Err(error) => {
            print_error(&error, &args.format);
            exit_for_error(&error)
        }
    }
}

fn cmd_revoke(args: &Args) -> u8 {
    let run = || -> Result<String, Error> {
        if args.rules.len() != 1 {
            return Err(usage_error("revoke needs exactly one --rule <rule.json>"));
        }
        let by = args
            .by
            .as_deref()
            .ok_or_else(|| usage_error("revoke needs --by <name>"))?;
        let reason = args
            .reason
            .as_deref()
            .ok_or_else(|| usage_error("revoke needs --reason <code>"))?;
        let now = resolve_now(args)?;
        // "-" names standard input, not a file to rewrite.
        if args.rules[0] == "-" && args.output.is_none() {
            return Err(usage_error("--rule - needs --out <file>"));
        }
        let _lock = match args.rules[0].as_str() {
            "-" => None,
            path => Some(lock_rule(path)?),
        };
        let doc = read_json(&args.rules[0])?;
        if doc.as_object().is_none() {
            return Err(Error::new(
                "invalid_rule",
                "revoke works on a file holding one rule object",
            ));
        }
        let revoked = revoke_rule(&doc, by, reason, now)?;
        write_rule_output(
            args,
            Some(args.rules[0].as_str()).filter(|p| *p != "-"),
            &revoked,
        )
    };
    match run() {
        Ok(path) => {
            if args.format == "json" {
                let doc = Value::Object(vec![
                    ("revoked".to_string(), Value::Bool(true)),
                    ("out".to_string(), Value::String(path)),
                ]);
                out(&json::to_compact(&doc));
            } else {
                out(&format!("revoked -> {path}"));
            }
            EXIT_OK
        }
        Err(error) => {
            print_error(&error, &args.format);
            exit_for_error(&error)
        }
    }
}

fn cmd_validate(args: &Args) -> u8 {
    if args.rules.is_empty() {
        print_error(
            &usage_error("validate needs at least one --rule <rule.json>"),
            &args.format,
        );
        return EXIT_INVALID;
    }
    match load_rules(&args.rules) {
        Ok(rules) => {
            if args.format == "json" {
                let doc = Value::Object(vec![
                    ("valid".to_string(), Value::Bool(true)),
                    (
                        "rules".to_string(),
                        Value::Array(
                            rules
                                .iter()
                                .map(|rule| {
                                    Value::Object(vec![
                                        ("id".to_string(), Value::String(rule.id.clone())),
                                        (
                                            "status".to_string(),
                                            Value::String(rule.status.as_str().to_string()),
                                        ),
                                        ("tool".to_string(), Value::String(rule.tool.clone())),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]);
                out(&json::to_pretty(&doc));
            } else {
                for rule in &rules {
                    out(&format!(
                        "valid: {} ({}, {})",
                        rule.id,
                        rule.status.as_str(),
                        rule.tool
                    ));
                }
            }
            EXIT_OK
        }
        Err(error) => {
            print_error(&error, &args.format);
            exit_for_error(&error)
        }
    }
}

fn cmd_check(args: &Args) -> u8 {
    if args.rules.is_empty() || args.call.is_none() {
        print_error(
            &usage_error("check needs --rule <rule.json> and --call <call.json>"),
            &args.format,
        );
        return EXIT_INVALID;
    }
    // Checking fails closed: unreadable or malformed rules or calls
    // produce a BLOCK decision, never an ALLOW and never a shrug.
    let outcome = (|| {
        let rules = load_rules(&args.rules).map_err(|e| {
            blocked_for_input_checked(
                if e.code == "io_error" {
                    "rule_unreadable"
                } else {
                    "invalid_rule"
                },
                0,
            )
        })?;
        let checked = rules
            .iter()
            .filter(|rule| {
                // Counted again after the call parses; this is the
                // number loaded, used only for blocked diagnostics.
                let _ = rule;
                true
            })
            .count();
        let call_doc = read_json(args.call.as_deref().expect("checked above")).map_err(|e| {
            blocked_for_input_checked(
                if e.code == "io_error" {
                    "call_unreadable"
                } else {
                    "malformed_call"
                },
                checked,
            )
        })?;
        let call = parse_tool_call(&call_doc)
            .map_err(|_| blocked_for_input_checked("invalid_call", checked))?;
        // Time comes from the host clock, or from the operator's
        // --now for replay. A call document cannot carry the time
        // it is judged at.
        let now = resolve_now(args)
            .map_err(|_| blocked_for_input_checked("invalid_timestamp", checked))?;
        Ok(evaluate(&rules, &call, now))
    })()
    .unwrap_or_else(|blocked| blocked);

    if args.format == "json" {
        out(&json::to_pretty(&outcome.to_value()));
    } else {
        out(&outcome.to_text());
    }
    outcome.decision.exit_code() as u8
}

fn main() -> ExitCode {
    let argv: Vec<String> = match std::env::args_os()
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<String>, _>>()
    {
        Ok(argv) => argv,
        Err(_) => {
            err_out("error: usage: arguments must be valid UTF-8");
            return ExitCode::from(EXIT_INVALID);
        }
    };
    let command = argv.get(1).map(String::as_str).unwrap_or("--help");
    let code = match command {
        "--help" | "-h" | "help" => {
            if argv.len() > 2 {
                print_error(&usage_error("--help takes no further arguments"), "text");
                EXIT_INVALID
            } else {
                out(HELP);
                EXIT_OK
            }
        }
        "--version" | "-V" | "version" => {
            if argv.len() > 2 {
                print_error(&usage_error("--version takes no further arguments"), "text");
                EXIT_INVALID
            } else {
                out(&format!("ondo-patch {}", env!("CARGO_PKG_VERSION")));
                EXIT_OK
            }
        }
        "demo" | "compile" | "approve" | "revoke" | "validate" | "check"
            if argv.len() == 3 && matches!(argv[2].as_str(), "--help" | "-h") =>
        {
            out(HELP);
            EXIT_OK
        }
        "demo" | "compile" | "approve" | "revoke" | "validate" | "check" => {
            match parse_args(&argv[2..]).and_then(|args| {
                validate_args_for(command, &args)?;
                Ok(args)
            }) {
                Ok(args) => match command {
                    "demo" => cmd_demo(&args),
                    "compile" => cmd_compile(&args),
                    "approve" => cmd_approve(&args),
                    "revoke" => cmd_revoke(&args),
                    "validate" => cmd_validate(&args),
                    _ => cmd_check(&args),
                },
                Err(error) => {
                    print_error(&error, "text");
                    EXIT_INVALID
                }
            }
        }
        other => {
            let _ = other;
            print_error(&usage_error("unknown command"), "text");
            EXIT_INVALID
        }
    };
    ExitCode::from(code)
}
