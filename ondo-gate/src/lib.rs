//! ONDO Gate: the small gate between an agent and its tools.
//!
//! `ondo-patch check` trusts whatever sits under `evidence` in the
//! call document. That is fine for a checker and fatal for a system
//! where the agent writes the call: the agent can invent its own
//! approval. The gate is the wrapper that closes that hole:
//!
//! ```text
//! agent -> ondo-gate -> ondo check -> real tool
//!               ^
//!         evidence store (written only by humans / verification systems)
//! ```
//!
//! - Any `evidence`, `context`, or `actor` the agent supplied is
//!   discarded. Only `tool` and `args` survive.
//! - Evidence comes from a store directory the agent cannot write.
//!   Each record is bound to the hash of the exact tool + arguments
//!   it was issued for, and carries the verified fields themselves
//!   (vendor, method, issuer, bound value) — the gate never fills
//!   evidence in from the agent's arguments.
//! - `ALLOW` forwards the stripped call to the tool command.
//!   `REQUIRE` parks the exact call in an approval queue.
//!   `BLOCK` refuses. Nothing else runs the tool.
//! - Evidence is single-use: it is claimed by atomic rename before
//!   the tool runs, so a replay — sequential, concurrent, or after
//!   a crash — finds nothing to spend a second time. The tool also
//!   receives an idempotency key bound to the call hash.
//! - The decision log carries hashes, rule ids, and reason codes,
//!   never argument or evidence values. With a log key, the call id
//!   in the log is an HMAC, so a leaked log cannot be dictionary-
//!   attacked back into account numbers.
//! - A manifest of approved rule ids + approval hashes, kept with
//!   the gate configuration, is the trust anchor for the rule set:
//!   a deleted, extra, rolled-back, or re-stamped rule fails closed
//!   even though its own file is internally consistent.

use ondo_patch::document::{parse_tool_call, Action, Rule, Status};
use ondo_patch::eval::{evaluate, Decision, Outcome, Reason};
use ondo_patch::hash::{hash_document, hash_equal, sha256_digest, valid_hash};
use ondo_patch::io::read_bounded;
use ondo_patch::json::{self, Error, Value};
use ondo_patch::time::format_utc;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

fn err(code: &'static str, message: impl Into<String>) -> Error {
    Error::new(code, message.into())
}

/// Hash binding evidence to one exact call: tool name plus the whole
/// arguments document, canonicalized. Changing any argument — the
/// destination, the amount by one cent, the currency — changes it.
pub fn call_hash(tool: &str, args: &Value) -> String {
    hash_document(&Value::Object(vec![
        ("args".to_string(), args.clone()),
        ("tool".to_string(), Value::String(tool.to_string())),
    ]))
}

/// HMAC-SHA256 hex, for log call ids that must not be reversible by
/// guessing low-entropy arguments.
pub fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        key_block[..32].copy_from_slice(&sha256_digest(key));
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let inner: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x36)
        .chain(message.iter().copied())
        .collect();
    let inner_hash = sha256_digest(&inner);
    let outer: Vec<u8> = key_block
        .iter()
        .map(|b| b ^ 0x5c)
        .chain(inner_hash.iter().copied())
        .collect();
    sha256_digest(&outer)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// What survives of an agent call: tool and args, nothing else.
pub struct StrippedCall {
    pub tool: String,
    pub args: Value,
    pub hash: String,
}

pub fn strip_agent_call(doc: &Value) -> Result<StrippedCall, Error> {
    // Full strict validation first (unknown top-level fields, tool
    // identifier shape, args object), then discard everything the
    // agent could use to approve itself.
    let call = parse_tool_call(doc)?;
    // Evidence binds the numeric value, but the tool receives the
    // source text. `500100e-2` equals 5001 here and may not in a lax
    // downstream parser, so exponent spellings are refused.
    if has_exponent(&call.args) {
        return Err(err(
            "invalid_call",
            "numbers in args must be written without an exponent",
        ));
    }
    Ok(StrippedCall {
        hash: call_hash(&call.tool, &call.args),
        tool: call.tool,
        args: call.args,
    })
}

fn has_exponent(value: &Value) -> bool {
    match value {
        Value::Number(text) => text.contains(['e', 'E']),
        Value::Array(items) => items.iter().any(has_exponent),
        Value::Object(entries) => entries.iter().any(|(_, v)| has_exponent(v)),
        _ => false,
    }
}

// ---------- rule manifest: the trust anchor for the rule set ----------

#[derive(Debug, Clone)]
pub struct ManifestEntry {
    pub id: String,
    pub approved_hash: String,
    /// Lifecycle state the operator pinned. The approval hash
    /// deliberately excludes status/revocation, so without this a
    /// rule file edited approved->revoked (or back) would pass the
    /// manifest untouched.
    pub status: String,
    pub revoked_at: Option<String>,
}

pub fn parse_manifest(doc: &Value) -> Result<Vec<ManifestEntry>, Error> {
    let entries = doc
        .as_object()
        .ok_or_else(|| err("invalid_manifest", "manifest must be a JSON object"))?;
    for (key, _) in entries {
        if key != "version" && key != "rules" {
            return Err(err(
                "invalid_manifest",
                "manifest contains an unknown field",
            ));
        }
    }
    match doc.get("version") {
        Some(Value::Number(n)) if n == "1" => {}
        _ => return Err(err("invalid_manifest", "manifest version must be 1")),
    }
    let rules = doc
        .get("rules")
        .and_then(Value::as_array)
        .ok_or_else(|| err("invalid_manifest", "manifest requires a rules array"))?;
    if rules.is_empty() || rules.len() > 256 {
        return Err(err(
            "invalid_manifest",
            "manifest must list between 1 and 256 rules",
        ));
    }
    let mut out = Vec::new();
    for entry in rules {
        let fields = entry
            .as_object()
            .ok_or_else(|| err("invalid_manifest", "manifest rule must be an object"))?;
        for (key, _) in fields {
            if !matches!(
                key.as_str(),
                "id" | "approved_hash" | "status" | "revoked_at"
            ) {
                return Err(err(
                    "invalid_manifest",
                    "manifest rule contains an unknown field",
                ));
            }
        }
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| ondo_patch::document::valid_identifier(id))
            .ok_or_else(|| err("invalid_manifest", "manifest rule id is invalid"))?
            .to_string();
        let approved_hash = entry
            .get("approved_hash")
            .and_then(Value::as_str)
            .filter(|hash| valid_hash(hash))
            .ok_or_else(|| err("invalid_manifest", "manifest approved_hash is invalid"))?
            .to_string();
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .filter(|s| matches!(*s, "approved" | "revoked"))
            .ok_or_else(|| {
                err(
                    "invalid_manifest",
                    "manifest rule status must be approved or revoked; regenerate the manifest",
                )
            })?
            .to_string();
        let revoked_at = match entry.get("revoked_at") {
            None => None,
            Some(value) => Some(
                value
                    .as_str()
                    .filter(|text| ondo_patch::time::parse_utc(text).is_some())
                    .ok_or_else(|| err("invalid_manifest", "manifest revoked_at is invalid"))?
                    .to_string(),
            ),
        };
        if (status == "revoked") != revoked_at.is_some() {
            return Err(err(
                "invalid_manifest",
                "manifest revoked_at must be present exactly for revoked rules",
            ));
        }
        if out.iter().any(|e: &ManifestEntry| e.id == id) {
            return Err(err("invalid_manifest", "manifest rule ids must be unique"));
        }
        out.push(ManifestEntry {
            id,
            approved_hash,
            status,
            revoked_at,
        });
    }
    Ok(out)
}

/// The loaded rule set must be exactly the manifest set: same ids,
/// same approval hashes, every rule approved (or revoked after
/// approval, which keeps its stamp). A candidate, a missing rule,
/// an extra rule, or a rolled-back older approval all fail here —
/// the hash inside a rule file alone cannot stop an attacker who
/// recomputes it, so the manifest lives with the gate configuration.
pub fn verify_manifest(rules: &[Rule], manifest: &[ManifestEntry]) -> Result<(), Error> {
    if rules.len() != manifest.len() {
        return Err(err(
            "manifest_mismatch",
            "rule set size does not match the manifest",
        ));
    }
    for entry in manifest {
        let rule = rules
            .iter()
            .find(|rule| rule.id == entry.id)
            .ok_or_else(|| err("manifest_mismatch", "a manifest rule is missing"))?;
        match &rule.approved_hash {
            Some(stamp) if hash_equal(stamp, &entry.approved_hash) => {}
            _ => {
                return Err(err(
                    "manifest_mismatch",
                    "a rule approval hash does not match the manifest",
                ))
            }
        }
        if rule.status == Status::Candidate {
            return Err(err(
                "manifest_mismatch",
                "a candidate rule is not in the approved manifest set",
            ));
        }
        let rule_revoked_at = rule.revoked_at.map(format_utc);
        if rule.status.as_str() != entry.status || rule_revoked_at != entry.revoked_at {
            return Err(err(
                "manifest_mismatch",
                "a rule lifecycle status does not match the manifest",
            ));
        }
    }
    Ok(())
}

pub fn manifest_value(rules: &[Rule]) -> Result<Value, Error> {
    let mut entries = Vec::new();
    for rule in rules {
        let stamp = rule
            .approved_hash
            .clone()
            .ok_or_else(|| err("invalid_rule", "only approved rules can enter the manifest"))?;
        let mut fields = vec![
            ("id".to_string(), Value::String(rule.id.clone())),
            ("approved_hash".to_string(), Value::String(stamp)),
            (
                "status".to_string(),
                Value::String(rule.status.as_str().to_string()),
            ),
        ];
        if let Some(revoked_at) = rule.revoked_at {
            fields.push((
                "revoked_at".to_string(),
                Value::String(format_utc(revoked_at)),
            ));
        }
        entries.push(Value::Object(fields));
    }
    entries.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .cmp(&b.get("id").and_then(Value::as_str))
    });
    Ok(Value::Object(vec![
        ("version".to_string(), Value::Number("1".to_string())),
        ("rules".to_string(), Value::Array(entries)),
    ]))
}

// ---------- evidence store ----------

pub struct EvidenceRecord {
    pub path: PathBuf,
    pub call_hash: String,
    pub evidence: Value,
}

fn check_store_permissions(path: &Path) -> Result<(), Error> {
    // A symlinked store (or .used) can redirect claims back into
    // the live store and make evidence replayable forever.
    if std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(err(
            "evidence_store_permissions",
            "evidence store must not be a symlink",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::metadata(path).map_err(|_| {
            err(
                "evidence_store_unavailable",
                "evidence store is unavailable",
            )
        })?;
        // The store is written only by humans / verification systems.
        // Group- or world-writable means the agent may be able to
        // plant its own approval: refuse to trust it.
        if metadata.mode() & 0o022 != 0 {
            return Err(err(
                "evidence_store_permissions",
                "evidence store must not be group- or world-writable",
            ));
        }
    }
    Ok(())
}

fn parse_evidence_record(doc: &Value, path: PathBuf) -> Result<EvidenceRecord, Error> {
    let entries = doc.as_object().ok_or_else(|| {
        err(
            "invalid_evidence_record",
            "evidence record must be an object",
        )
    })?;
    for (key, _) in entries {
        if !matches!(
            key.as_str(),
            "version" | "call_hash" | "evidence" | "issued_at"
        ) {
            return Err(err(
                "invalid_evidence_record",
                "evidence record contains an unknown field",
            ));
        }
    }
    match doc.get("version") {
        Some(Value::Number(n)) if n == "1" => {}
        _ => {
            return Err(err(
                "invalid_evidence_record",
                "evidence record version must be 1",
            ))
        }
    }
    let call_hash = doc
        .get("call_hash")
        .and_then(Value::as_str)
        .filter(|hash| valid_hash(hash))
        .ok_or_else(|| err("invalid_evidence_record", "evidence call_hash is invalid"))?
        .to_string();
    if let Some(issued_at) = doc.get("issued_at") {
        let valid = issued_at
            .as_str()
            .map(|text| ondo_patch::time::parse_utc(text).is_some())
            .unwrap_or(false);
        if !valid {
            return Err(err(
                "invalid_evidence_record",
                "evidence issued_at must be a UTC timestamp",
            ));
        }
    }
    let evidence = doc
        .get("evidence")
        .filter(|value| value.as_object().is_some())
        .cloned()
        .ok_or_else(|| err("invalid_evidence_record", "evidence must be an object"))?;
    Ok(EvidenceRecord {
        path,
        call_hash,
        evidence,
    })
}

/// Find unspent evidence records bound to exactly this call hash.
/// Any malformed record in the store fails the whole lookup closed:
/// a store nobody can read cleanly is not a store to trust. A record
/// that vanishes mid-scan was claimed by a concurrent gate and is
/// skipped, so parallel calls do not block each other.
pub fn find_evidence(dir: &Path, wanted_hash: &str) -> Result<Vec<EvidenceRecord>, Error> {
    check_store_permissions(dir)?;
    let mut paths: Vec<PathBuf> = Vec::new();
    let listing = std::fs::read_dir(dir).map_err(|_| {
        err(
            "evidence_store_unavailable",
            "evidence store is unavailable",
        )
    })?;
    for entry in listing {
        let entry = entry.map_err(|_| {
            err(
                "evidence_store_unavailable",
                "evidence store is unavailable",
            )
        })?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        // A record claimed by a concurrent gate between the listing
        // and here is simply gone; that is not a broken store.
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => {
                return Err(err(
                    "evidence_store_unavailable",
                    "evidence store is unavailable",
                ))
            }
        };
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(err(
                "invalid_evidence_record",
                "evidence store contains a non-regular file",
            ));
        }
        if let Err(error) = check_store_permissions(&path) {
            if !path.exists() {
                continue;
            }
            return Err(error);
        }
        paths.push(path);
    }
    paths.sort();
    if paths.len() > 10_000 {
        return Err(err(
            "evidence_store_unavailable",
            "evidence store holds too many records",
        ));
    }
    let mut found = Vec::new();
    for path in paths {
        let Some(text) = read_record(&path)? else {
            continue;
        };
        let doc = json::parse(&text)
            .map_err(|_| err("invalid_evidence_record", "evidence record is malformed"))?;
        let record = parse_evidence_record(&doc, path)?;
        if hash_equal(&record.call_hash, wanted_hash) {
            found.push(record);
        }
    }
    // Read the spent set after the store: a record claimed during the
    // scan is then visible here.
    if !found.is_empty() {
        let spent = spent_records(dir, wanted_hash)?;
        found.retain(|record| !replays(&record.evidence, &spent));
    }
    Ok(found)
}

/// Read one record; `None` when a concurrent gate claimed it. The
/// name can be claimed and re-issued between two system calls, so a
/// failed read is retried before the record is called unreadable.
fn read_record(path: &Path) -> Result<Option<String>, Error> {
    let text = path.to_str().ok_or_else(|| {
        err(
            "evidence_store_unavailable",
            "evidence store path is not UTF-8",
        )
    })?;
    for _ in 0..5 {
        match read_bounded(text) {
            Ok(contents) => return Ok(Some(contents)),
            Err(_) if !path.exists() => return Ok(None),
            Err(_) => std::thread::yield_now(),
        }
    }
    Err(err(
        "invalid_evidence_record",
        "evidence record is unreadable",
    ))
}

/// Create a directory that is owner-only from its first instant, so a
/// concurrent gate never sees it with umask-default permissions.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Evidence documents already spent for this exact call.
fn spent_records(dir: &Path, wanted_hash: &str) -> Result<Vec<Value>, Error> {
    let unavailable = || {
        err(
            "evidence_store_unavailable",
            "spent-evidence directory is unavailable",
        )
    };
    let used = dir.join(".used");
    let listing = match std::fs::read_dir(&used) {
        Ok(listing) => listing,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(unavailable()),
    };
    check_store_permissions(&used)?;
    let prefix = wanted_hash.trim_start_matches("sha256:");
    let mut spent = Vec::new();
    for entry in listing {
        let entry = entry.map_err(|_| unavailable())?;
        if !entry.file_name().to_string_lossy().starts_with(prefix) {
            continue;
        }
        let path = entry.path();
        let text =
            read_bounded(path.to_str().ok_or_else(unavailable)?).map_err(|_| unavailable())?;
        let doc = json::parse(&text).map_err(|_| unavailable())?;
        spent.push(parse_evidence_record(&doc, path)?.evidence);
    }
    Ok(spent)
}

fn artifact_ids<'a>(value: &'a Value, out: &mut Vec<&'a str>) {
    match value {
        Value::Object(entries) => {
            for (key, inner) in entries {
                match inner.as_str() {
                    Some(text) if key == "artifact_id" => out.push(text),
                    _ => artifact_ids(inner, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| artifact_ids(item, out)),
        _ => {}
    }
}

/// True when this evidence repeats a spent one: the same document, or
/// a document citing the same verification artifact.
fn replays(evidence: &Value, spent: &[Value]) -> bool {
    let mut mine = Vec::new();
    artifact_ids(evidence, &mut mine);
    spent.iter().any(|old| {
        let mut theirs = Vec::new();
        artifact_ids(old, &mut theirs);
        hash_document(old) == hash_document(evidence) || mine.iter().any(|id| theirs.contains(id))
    })
}

/// Spend evidence exactly once. The claim is an atomic rename into
/// `.used/`; whoever wins the rename owns the spend, and every
/// replay — concurrent or later — finds the record gone. Claiming
/// happens before the tool runs: a crash after the claim burns the
/// evidence (fail safe, a human re-issues), it never pays twice.
pub fn claim_evidence(record: &EvidenceRecord) -> Result<PathBuf, Error> {
    let dir = record.path.parent().ok_or_else(|| {
        err(
            "evidence_store_unavailable",
            "evidence record has no directory",
        )
    })?;
    let used = dir.join(".used");
    match create_private_dir(&used) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            check_store_permissions(&used)?;
        }
        Err(_) => {
            return Err(err(
                "evidence_store_unavailable",
                "could not open the spent-evidence directory",
            ))
        }
    }
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let target = used.join(format!(
        "{}-{}-{}.json",
        record.call_hash.trim_start_matches("sha256:"),
        std::process::id(),
        stamp
    ));
    std::fs::rename(&record.path, &target).map_err(|_| {
        err(
            "evidence_replay",
            "evidence was already spent or could not be claimed",
        )
    })?;
    // Make the claim durable before the tool runs: a power loss
    // must not resurrect spent evidence after the effect.
    #[cfg(unix)]
    for directory in [dir, used.as_path()] {
        if let Ok(handle) = std::fs::File::open(directory) {
            let _ = handle.sync_all();
        }
    }
    Ok(target)
}

/// Operator side: issue one evidence record for one exact call.
/// The evidence document must carry the verified fields themselves;
/// this helper only binds it to the call hash and files it.
pub fn issue_evidence(
    dir: &Path,
    call: &StrippedCall,
    evidence: &Value,
    issued_at: i64,
) -> Result<PathBuf, Error> {
    if evidence.as_object().is_none() {
        return Err(err("invalid_evidence_record", "evidence must be an object"));
    }
    check_store_permissions(dir)?;
    let stem = call.hash.trim_start_matches("sha256:");
    let path = dir.join(format!("{stem}.json"));
    let path_text = path
        .to_str()
        .ok_or_else(|| err("io_error", "evidence store path is not UTF-8"))?;
    // Check-then-write must not interleave between two issuers.
    let _lock = ondo_patch::io::lock_rule(path_text)?;
    if replays(evidence, &spent_records(dir, &call.hash)?) {
        return Err(err(
            "evidence_already_spent",
            "this verification was already spent for this call; verify again to get new evidence",
        ));
    }
    // One unspent authorization per exact call: an operator retry
    // after a crash must not mint a second spend.
    if !find_evidence(dir, &call.hash)?.is_empty() {
        return Err(err(
            "evidence_exists",
            "unspent evidence already exists for this exact call",
        ));
    }
    let record = Value::Object(vec![
        ("version".to_string(), Value::Number("1".to_string())),
        ("call_hash".to_string(), Value::String(call.hash.clone())),
        ("evidence".to_string(), evidence.clone()),
        (
            "issued_at".to_string(),
            Value::String(format_utc(issued_at)),
        ),
    ]);
    // Validate exactly what a reader will see: a record the gate
    // cannot read back would block every call, not just this one.
    let contents = format!("{}\n", json::to_pretty(&record));
    if contents.len() > ondo_patch::io::MAX_INPUT_BYTES {
        return Err(err("invalid_evidence_record", "evidence is too large"));
    }
    let reread = json::parse(&contents).map_err(|_| {
        err(
            "invalid_evidence_record",
            "evidence is nested or sized too deeply",
        )
    })?;
    parse_evidence_record(&reread, path.clone())?;
    ondo_patch::io::write_atomic_owner_only(path_text, &contents, false)?;
    Ok(path)
}

// ---------- the gate itself ----------

pub struct GateConfig {
    pub evidence_dir: PathBuf,
    pub queue_dir: PathBuf,
    pub log_path: PathBuf,
    pub log_key: Option<Vec<u8>>,
    /// Tools that must be covered by a rule: listing one here makes a
    /// missing rule a configuration error.
    pub sensitive_tools: Vec<String>,
    /// The only tools where a call no rule matches may run. Every
    /// other tool blocks such a call, so lying about `source` or
    /// inventing a vendor cannot route around a rule by default.
    pub unmatched_ok_tools: Vec<String>,
    /// When non-empty, only these tools may pass the gate at all.
    pub allowed_tools: Vec<String>,
    /// Operator-chosen tool command. The agent never supplies this.
    pub tool_command: Option<Vec<String>>,
    pub tool_timeout_seconds: u64,
}

#[derive(Debug, Clone)]
pub struct GateOutcome {
    pub decision: Decision,
    pub call_hash: String,
    pub tool: String,
    pub reasons: Vec<Reason>,
    pub matched_rules: Vec<String>,
    pub evidence_consumed: bool,
    pub queued: bool,
    pub tool_ran: bool,
    pub tool_exit: Option<i32>,
    /// No tool command was configured: this is a probe, never an
    /// authorization, because no evidence was spent.
    pub dry_run: bool,
}

impl GateOutcome {
    pub fn to_value(&self) -> Value {
        let reasons = self
            .reasons
            .iter()
            .map(|reason| {
                Value::Object(vec![
                    ("rule_id".to_string(), Value::String(reason.rule_id.clone())),
                    ("code".to_string(), Value::String(reason.code.to_string())),
                    (
                        "paths".to_string(),
                        Value::Array(
                            reason
                                .paths
                                .iter()
                                .map(|p| Value::String(p.clone()))
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        Value::Object(vec![
            (
                "decision".to_string(),
                Value::String(self.decision.as_str().to_string()),
            ),
            (
                "call_hash".to_string(),
                Value::String(self.call_hash.clone()),
            ),
            ("tool".to_string(), Value::String(self.tool.clone())),
            ("reasons".to_string(), Value::Array(reasons)),
            (
                "matched_rules".to_string(),
                Value::Array(
                    self.matched_rules
                        .iter()
                        .map(|id| Value::String(id.clone()))
                        .collect(),
                ),
            ),
            (
                "evidence_consumed".to_string(),
                Value::Bool(self.evidence_consumed),
            ),
            ("queued".to_string(), Value::Bool(self.queued)),
            ("tool_ran".to_string(), Value::Bool(self.tool_ran)),
            ("dry_run".to_string(), Value::Bool(self.dry_run)),
            (
                "tool_exit".to_string(),
                match self.tool_exit {
                    Some(code) => Value::Number(code.to_string()),
                    None => Value::Null,
                },
            ),
        ])
    }

    /// What the agent may see: the decision and the call hash, no
    /// rule ids, limits, or field paths to probe against.
    pub fn to_agent_value(&self) -> Value {
        Value::Object(vec![
            (
                "decision".to_string(),
                Value::String(self.decision.as_str().to_string()),
            ),
            (
                "call_hash".to_string(),
                Value::String(self.call_hash.clone()),
            ),
        ])
    }
}

fn blocked(call_hash: String, tool: String, code: &'static str) -> GateOutcome {
    GateOutcome {
        decision: Decision::Block,
        call_hash,
        tool,
        reasons: vec![Reason {
            rule_id: "-".to_string(),
            code,
            paths: Vec::new(),
        }],
        matched_rules: Vec::new(),
        evidence_consumed: false,
        queued: false,
        tool_ran: false,
        tool_exit: None,
        dry_run: false,
    }
}

/// Canonical form of a path that may not exist yet, so `./store` and
/// `store` compare equal.
fn resolved(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match (std::fs::canonicalize(parent), path.file_name()) {
        (Ok(real), Some(name)) => real.join(name),
        _ => path.to_path_buf(),
    }
}

/// Store, queue, and log must not overlap.
fn separate_paths(config: &GateConfig) -> bool {
    let store = resolved(&config.evidence_dir);
    let queue = resolved(&config.queue_dir);
    let log = resolved(&config.log_path);
    !store.starts_with(&queue)
        && !queue.starts_with(&store)
        && !log.starts_with(&store)
        && !log.starts_with(&queue)
}

fn log_id(config: &GateConfig, call_hash: &str) -> String {
    match &config.log_key {
        Some(key) => format!("hmac-sha256:{}", hmac_hex(key, call_hash.as_bytes())),
        None => call_hash.to_string(),
    }
}

/// Append one decision line: time, call id, tool, decision, reason
/// codes, matched rules, evidence/queue/tool flags. Never argument
/// or evidence values.
fn append_log(config: &GateConfig, outcome: &GateOutcome, now: i64) -> Result<(), Error> {
    let line = Value::Object(vec![
        ("at".to_string(), Value::String(format_utc(now))),
        (
            "call_id".to_string(),
            Value::String(log_id(config, &outcome.call_hash)),
        ),
        ("tool".to_string(), Value::String(outcome.tool.clone())),
        (
            "decision".to_string(),
            Value::String(outcome.decision.as_str().to_string()),
        ),
        (
            "reasons".to_string(),
            Value::Array(
                outcome
                    .reasons
                    .iter()
                    .map(|r| Value::String(format!("{}:{}", r.rule_id, r.code)))
                    .collect(),
            ),
        ),
        (
            "evidence_consumed".to_string(),
            Value::Bool(outcome.evidence_consumed),
        ),
        ("queued".to_string(), Value::Bool(outcome.queued)),
        ("tool_ran".to_string(), Value::Bool(outcome.tool_ran)),
        ("dry_run".to_string(), Value::Bool(outcome.dry_run)),
        (
            "tool_exit".to_string(),
            match outcome.tool_exit {
                Some(code) => Value::Number(code.to_string()),
                None => Value::Null,
            },
        ),
    ]);
    if let Ok(metadata) = std::fs::symlink_metadata(&config.log_path) {
        if metadata.file_type().is_symlink() {
            return Err(err("log_unavailable", "decision log must not be a symlink"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.mode() & 0o022 != 0 {
                return Err(err(
                    "log_unavailable",
                    "decision log must not be group- or world-writable",
                ));
            }
        }
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&config.log_path)
        .map_err(|_| err("log_unavailable", "decision log is unavailable"))?;
    file.write_all(format!("{}\n", json::to_compact(&line)).as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| err("log_unavailable", "decision log is unavailable"))
}

fn write_queue(
    config: &GateConfig,
    call: &StrippedCall,
    outcome: &GateOutcome,
    now: i64,
) -> Result<(), Error> {
    match create_private_dir(&config.queue_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            // An existing queue is held to the same standard as the
            // evidence store: no symlink, not group/world-writable.
            check_store_permissions(&config.queue_dir)
                .map_err(|_| err("queue_unavailable", "approval queue is unavailable"))?;
        }
        Err(_) => return Err(err("queue_unavailable", "approval queue is unavailable")),
    }
    // The queued snapshot is the exact stripped call the gate judged.
    // A human approves this snapshot or nothing; the agent cannot
    // edit it afterwards because approval issues evidence bound to
    // this call hash.
    let entry = Value::Object(vec![
        ("version".to_string(), Value::Number("1".to_string())),
        ("call_hash".to_string(), Value::String(call.hash.clone())),
        ("tool".to_string(), Value::String(call.tool.clone())),
        ("args".to_string(), call.args.clone()),
        (
            "reasons".to_string(),
            Value::Array(
                outcome
                    .reasons
                    .iter()
                    .map(|r| Value::String(format!("{}:{}", r.rule_id, r.code)))
                    .collect(),
            ),
        ),
        ("queued_at".to_string(), Value::String(format_utc(now))),
    ]);
    let path = config
        .queue_dir
        .join(format!("{}.json", call.hash.trim_start_matches("sha256:")));
    if path.exists() {
        // Already queued only if the planted/existing entry is this
        // exact call. A different snapshot under this hash is
        // tampering aimed at the human approver: refuse.
        let existing = read_bounded(path.to_str().unwrap_or(""))
            .and_then(|text| json::parse(&text))
            .map_err(|_| err("queue_unavailable", "queued entry is unreadable"))?;
        let same = existing.get("call_hash").and_then(Value::as_str) == Some(call.hash.as_str())
            && existing.get("tool").and_then(Value::as_str) == Some(call.tool.as_str())
            && existing
                .get("args")
                .map(|args| hash_document(args) == hash_document(&call.args))
                .unwrap_or(false);
        return if same {
            Ok(())
        } else {
            Err(err(
                "queue_tampered",
                "queued entry does not match this call",
            ))
        };
    }
    // Bound the queue so an agent cannot fill the disk with
    // near-duplicate calls awaiting approval.
    let queued = std::fs::read_dir(&config.queue_dir)
        .map(|listing| listing.count())
        .unwrap_or(usize::MAX);
    if queued >= 1000 {
        return Err(err("queue_full", "approval queue is full"));
    }
    let contents = format!("{}\n", json::to_pretty(&entry));
    match ondo_patch::io::write_atomic_owner_only(
        path.to_str()
            .ok_or_else(|| err("queue_unavailable", "queue path is not UTF-8"))?,
        &contents,
        false,
    ) {
        Ok(()) => Ok(()),
        Err(e) if e.code == "output_exists" => Ok(()),
        Err(_) => Err(err("queue_unavailable", "approval queue is unavailable")),
    }
}

/// Kill the tool's process group (it is started as its own leader).
fn kill_group(pid: u32) {
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("/bin/kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = pid;
}

fn run_tool(config: &GateConfig, call: &StrippedCall) -> Result<i32, Error> {
    let command = config
        .tool_command
        .as_ref()
        .ok_or_else(|| err("tool_unavailable", "no tool command configured"))?;
    let (program, args) = command
        .split_first()
        .ok_or_else(|| err("tool_unavailable", "no tool command configured"))?;
    if program.is_empty() {
        return Err(err("tool_unavailable", "no tool command configured"));
    }
    // The tool receives the exact stripped call the gate judged, plus
    // an idempotency key bound to its hash, so a retry after a crash
    // cannot apply the same approved call twice downstream. The
    // gate's own environment is not inherited: operator secrets in
    // it must not leak into a tool process.
    let envelope = Value::Object(vec![
        ("tool".to_string(), Value::String(call.tool.clone())),
        ("args".to_string(), call.args.clone()),
        (
            "idempotency_key".to_string(),
            Value::String(call.hash.clone()),
        ),
    ]);
    let mut builder = std::process::Command::new(program);
    builder
        .args(args)
        .env_clear()
        .env("ONDO_IDEMPOTENCY_KEY", &call.hash)
        .env("ONDO_CALL_HASH", &call.hash)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(path) = std::env::var_os("PATH") {
        builder.env("PATH", path);
    }
    #[cfg(unix)]
    {
        // Own process group, so a timeout kills grandchildren too,
        // not just the direct child.
        use std::os::unix::process::CommandExt;
        builder.process_group(0);
    }
    let mut child = builder
        .spawn()
        .map_err(|_| err("tool_unavailable", "tool command could not start"))?;
    let child_pid = child.id();
    // Write stdin and drain stdout/stderr concurrently: a chatty
    // tool must not wedge on a full pipe, and a tool that never
    // reads stdin must not hang the gate past its deadline.
    let payload = format!("{}\n", json::to_compact(&envelope)).into_bytes();
    let writer = child
        .stdin
        .take()
        .map(|mut stdin| std::thread::spawn(move || stdin.write_all(&payload).is_ok()));
    // Drain to the end: closing a pipe early kills a chatty tool with
    // SIGPIPE halfway through its work.
    fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut pipe, &mut std::io::sink());
        })
    }
    let drains: Vec<_> = child
        .stdout
        .take()
        .map(drain)
        .into_iter()
        .chain(child.stderr.take().map(drain))
        .collect();
    let deadline = std::time::Instant::now()
        + std::time::Duration::from_secs(config.tool_timeout_seconds.max(1));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    kill_group(child_pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(err("tool_timeout", "tool command timed out"));
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(_) => return Err(err("tool_unavailable", "tool command failed")),
        }
    };
    // A background process left by the tool can hold the pipes open
    // forever. Give it a short grace period, then kill the group, and
    // never join a thread that still has not finished.
    let grace = deadline.min(std::time::Instant::now() + std::time::Duration::from_secs(2));
    let busy = || {
        drains.iter().any(|t| !t.is_finished()) || writer.as_ref().is_some_and(|t| !t.is_finished())
    };
    while busy() && std::time::Instant::now() < grace {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    if busy() {
        kill_group(child_pid);
    }
    let wrote = writer
        .map(|thread| {
            let settle = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while !thread.is_finished() && std::time::Instant::now() < settle {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            thread.is_finished() && thread.join().unwrap_or(false)
        })
        .unwrap_or(false);
    if !wrote {
        // The tool never received the call it was judged on; that is
        // a failure, not a success, whatever its exit code says.
        return Err(err(
            "tool_unavailable",
            "tool command did not accept the call",
        ));
    }
    Ok(status.code().unwrap_or(-1))
}

/// Run one agent call through the gate. Every failure path is a
/// BLOCK outcome; the tool runs only on a logged ALLOW.
pub fn process(
    call_doc: &Value,
    rules: &[Rule],
    manifest: Option<&[ManifestEntry]>,
    config: &GateConfig,
    now: i64,
) -> GateOutcome {
    let raw_hash = hash_document(call_doc);
    let call = match strip_agent_call(call_doc) {
        Ok(call) => call,
        Err(_) => {
            let outcome = blocked(raw_hash, "-".to_string(), "invalid_call");
            let _ = append_log(config, &outcome, now);
            return outcome;
        }
    };
    let finish = |mut outcome: GateOutcome| -> GateOutcome {
        if append_log(config, &outcome, now).is_err() && outcome.decision != Decision::Block {
            outcome.decision = Decision::Block;
            outcome.reasons.push(Reason {
                rule_id: "-".to_string(),
                code: "log_unavailable",
                paths: Vec::new(),
            });
            outcome.tool_ran = false;
            outcome.queued = false;
        }
        outcome
    };

    // Configuration is part of the security boundary. An empty
    // allowlist used to mean "every tool may pass", so an alias or
    // shell tool reached the operator's one tool command unchecked;
    // a mistyped sensitive tool silently matched nothing. Both now
    // fail closed before any call is judged.
    let config_ok = !config.allowed_tools.is_empty()
        && config
            .allowed_tools
            .iter()
            .chain(config.sensitive_tools.iter())
            .all(|tool| ondo_patch::document::valid_identifier(tool))
        && config
            .sensitive_tools
            .iter()
            .all(|tool| config.allowed_tools.contains(tool))
        && config
            .sensitive_tools
            .iter()
            .all(|tool| rules.iter().any(|rule| &rule.tool == tool))
        && config.unmatched_ok_tools.iter().all(|tool| {
            config.allowed_tools.contains(tool) && !config.sensitive_tools.contains(tool)
        })
        && separate_paths(config);
    if !config_ok {
        // With overlapping paths the log itself would poison the
        // store: refuse without writing.
        if !separate_paths(config) {
            return blocked(call.hash, call.tool, "gate_misconfigured");
        }
        return finish(blocked(call.hash, call.tool, "gate_misconfigured"));
    }
    if let Some(manifest) = manifest {
        if verify_manifest(rules, manifest).is_err() {
            return finish(blocked(call.hash, call.tool, "manifest_mismatch"));
        }
    }
    if !config.allowed_tools.contains(&call.tool) {
        return finish(blocked(call.hash, call.tool, "tool_not_allowed"));
    }

    let candidates = match find_evidence(&config.evidence_dir, &call.hash) {
        Ok(candidates) => candidates,
        Err(error) => {
            let code = match error.code {
                "evidence_store_permissions" => "evidence_store_permissions",
                "invalid_evidence_record" => "invalid_evidence_record",
                _ => "evidence_store_unavailable",
            };
            return finish(blocked(call.hash, call.tool, code));
        }
    };

    // Judge with each candidate record (and with none). A stale or
    // wrong record must not permanently block the correct one filed
    // beside it; the record that satisfies the rules is the one
    // claimed. Preference: ALLOW, then REQUIRE (renewable), then
    // BLOCK.
    let judge = |evidence: Option<&EvidenceRecord>| -> Option<Outcome> {
        let judged = Value::Object(vec![
            ("tool".to_string(), Value::String(call.tool.clone())),
            ("args".to_string(), call.args.clone()),
            (
                "evidence".to_string(),
                evidence
                    .map(|record| record.evidence.clone())
                    .unwrap_or_else(|| Value::Object(Vec::new())),
            ),
        ]);
        parse_tool_call(&judged)
            .ok()
            .map(|parsed| evaluate(rules, &parsed, now))
    };
    let mut best: Option<(Outcome, Option<usize>)> = None;
    let rank = |decision: Decision| match decision {
        Decision::Allow => 2,
        Decision::Require => 1,
        Decision::Block => 0,
    };
    for index in 0..=candidates.len() {
        let evidence = if index < candidates.len() {
            Some(&candidates[index])
        } else if candidates.is_empty() {
            None
        } else {
            continue;
        };
        let Some(outcome) = judge(evidence) else {
            return finish(blocked(call.hash, call.tool, "invalid_call"));
        };
        let better = best
            .as_ref()
            .map(|(current, _)| rank(outcome.decision) > rank(current.decision))
            .unwrap_or(true);
        if better {
            best = Some((
                outcome,
                if index < candidates.len() {
                    Some(index)
                } else {
                    None
                },
            ));
        }
    }
    let (outcome, evidence_index) = best.expect("at least the no-evidence judgement ran");
    let evidence = evidence_index.map(|index| &candidates[index]);
    let mut gate = GateOutcome {
        decision: outcome.decision,
        call_hash: call.hash.clone(),
        tool: call.tool.clone(),
        reasons: outcome.reasons,
        matched_rules: outcome.matched_rules,
        evidence_consumed: false,
        queued: false,
        tool_ran: false,
        tool_exit: None,
        dry_run: config.tool_command.is_none(),
    };

    if gate.decision == Decision::Allow
        && gate.matched_rules.is_empty()
        && !config.unmatched_ok_tools.contains(&call.tool)
    {
        gate.decision = Decision::Block;
        gate.reasons.push(Reason {
            rule_id: "-".to_string(),
            code: "no_rule_matched",
            paths: Vec::new(),
        });
        return finish(gate);
    }

    match gate.decision {
        Decision::Require => {
            // Log before queueing: a REQUIRE that cannot be logged
            // must not leave a queue entry behind.
            let mut intent = gate.clone();
            intent.queued = true;
            if append_log(config, &intent, now).is_err() {
                gate.decision = Decision::Block;
                gate.reasons.push(Reason {
                    rule_id: "-".to_string(),
                    code: "log_unavailable",
                    paths: Vec::new(),
                });
                return gate;
            }
            match write_queue(config, &call, &gate, now) {
                Ok(()) => {
                    gate.queued = true;
                    gate
                }
                Err(error) => {
                    gate.decision = Decision::Block;
                    gate.reasons.push(Reason {
                        rule_id: "-".to_string(),
                        code: if error.code == "queue_tampered" {
                            "queue_tampered"
                        } else if error.code == "queue_full" {
                            "queue_full"
                        } else {
                            "queue_unavailable"
                        },
                        paths: Vec::new(),
                    });
                    let _ = append_log(config, &gate, now);
                    gate
                }
            }
        }
        Decision::Block => finish(gate),
        Decision::Allow => {
            if config.tool_command.is_none() {
                // Dry run: decision only. Evidence is NOT claimed;
                // a probe must not burn the one spend.
                return finish(gate);
            }
            // Only a satisfied rule that reads `evidence.*` spends a
            // record; a rule over args alone needs none.
            let relied = gate.reasons.iter().any(|reason| {
                reason.code == "requirements_satisfied"
                    && rules.iter().any(|rule| {
                        rule.id == reason.rule_id
                            && matches!(&rule.action, Action::Require(list)
                                if list.iter().any(|c| c.path.starts_with("evidence.")))
                    })
            });
            // Log the intent before claiming or running anything.
            // If the log cannot be written, evidence stays unspent
            // and the tool does not run.
            let mut intent = gate.clone();
            intent.tool_ran = true;
            intent.evidence_consumed = relied;
            if append_log(config, &intent, now).is_err() {
                gate.decision = Decision::Block;
                gate.reasons.push(Reason {
                    rule_id: "-".to_string(),
                    code: "log_unavailable",
                    paths: Vec::new(),
                });
                return gate;
            }
            if relied {
                match evidence {
                    Some(record) => match claim_evidence(record) {
                        Ok(_) => gate.evidence_consumed = true,
                        Err(_) => {
                            gate.decision = Decision::Block;
                            gate.reasons.push(Reason {
                                rule_id: "-".to_string(),
                                code: "evidence_replay",
                                paths: Vec::new(),
                            });
                            let _ = append_log(config, &gate, now);
                            return gate;
                        }
                    },
                    None => {
                        gate.decision = Decision::Block;
                        gate.reasons.push(Reason {
                            rule_id: "-".to_string(),
                            code: "evidence_missing_at_gate",
                            paths: Vec::new(),
                        });
                        let _ = append_log(config, &gate, now);
                        return gate;
                    }
                }
            }
            // The approval has been acted on; drop its queue entry.
            let stem = call.hash.trim_start_matches("sha256:");
            let _ = std::fs::remove_file(config.queue_dir.join(format!("{stem}.json")));
            let gate = match run_tool(config, &call) {
                Ok(code) => {
                    gate.tool_ran = true;
                    gate.tool_exit = Some(code);
                    if code != 0 {
                        gate.reasons.push(Reason {
                            rule_id: "-".to_string(),
                            code: "tool_failed",
                            paths: Vec::new(),
                        });
                    }
                    gate
                }
                Err(error) => {
                    gate.tool_ran = true;
                    gate.reasons.push(Reason {
                        rule_id: "-".to_string(),
                        code: if error.code == "tool_timeout" {
                            "tool_timeout"
                        } else {
                            "tool_unavailable"
                        },
                        paths: Vec::new(),
                    });
                    gate
                }
            };
            // Second line: what actually happened. The effect has
            // already occurred, so a write failure cannot undo it.
            let _ = append_log(config, &gate, now);
            gate
        }
    }
}
