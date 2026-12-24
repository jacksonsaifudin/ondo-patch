# ONDO Gate

The small gate between an AI agent and its tools. It exists because
of one hole in any checker that reads a call document: **the agent
writes the call document.** If `evidence` sits inside it, the agent
can invent its own approval, and the checker will faithfully verify
the invention.

```text
agent -> ondo-gate -> ondo check -> real tool
              ^
        evidence store (written only by humans / verification systems)
```

## What the gate does

1. **Strips the agent's call.** Only `tool` and `args` survive.
   `evidence`, `context`, and `actor` supplied by the agent are
   discarded, however perfect they look.
2. **Attaches evidence from the store.** Each record in the evidence
   directory is bound to the hash of the exact tool + arguments it
   was issued for, and carries the verified fields themselves
   (vendor, method, issuer, artifact, timestamp, bound value). The
   gate never fills evidence in from the agent's arguments, and
   never searches for "similar" evidence.
3. **Judges with ONDO Patch rules.** The loaded rule set must match
   a manifest of approved rule ids, approval hashes, and lifecycle
   status kept with the
   gate configuration. A deleted, extra, rolled-back, or
   edited-and-restamped rule fails closed.
4. **Acts on the decision.**
   - `ALLOW` — the decision is logged first; then evidence (when
     a rule relied on it) is claimed by atomic rename, and only
     then the stripped call is forwarded to the operator's tool
     command as JSON on stdin, with `ONDO_IDEMPOTENCY_KEY` set to
     the call hash. No tool command means dry run: a probe that
     spends nothing. A would-be `ALLOW` then exits `6`, never `0`,
     because it authorizes nothing.
   - `REQUIRE` — the exact stripped call is parked in the queue
     directory for a human. Approving means issuing evidence bound
     to that call hash; the agent cannot edit the queued snapshot
     into a different call, because different arguments are a
     different hash with no evidence.
   - `BLOCK` — refused, logged, tool never runs. Malformed calls,
     an unreadable store, a manifest mismatch, and an unwritable
     log all land here: the gate fails closed.
5. **Spends evidence once.** A spent verification (same document
   or same `artifact_id` for the same call) is refused even if it
   is filed again. The claim happens before the tool
   runs, so sequential replay, 20 concurrent replays, and a crash
   after the tool succeeds all produce exactly one tool effect. A
   crash after the claim burns the evidence; a human re-issues.
   That is the safe direction to fail.
6. **Logs without values.** Time, call id, tool, decision, reason
   codes, flags, tool exit code — one line before the tool runs
   and one after. Never argument or evidence values. Pass
   `--log-key-file` and the call id becomes an HMAC, so a leaked
   log cannot be dictionary-attacked back into account numbers.

The tool rails fail closed by default:

- A call that no rule matches is `BLOCK`. Lying about `source`,
  inventing a vendor, or renaming the change type cannot route
  around a rule. The tradeoff is real: legitimate paths (a portal
  change) need their own rule, or they block too.
- `--allow-unmatched <tool>` — the explicit opt-out. Unmatched
  calls to this tool run without evidence; use it only where that
  is acceptable.
- `--sensitive-tool <tool>` — asserts the tool is covered by a
  rule; a missing rule is a configuration error.
- `--allow-tool <tool>` — required. Only these tools pass at all;
  tool aliases and generic shell/HTTP tools block, and a gate
  with no allowlist refuses as misconfigured. A sensitive tool
  must be allowlisted and covered by a rule, so a mistyped
  `--sensitive-tool` fails closed instead of matching nothing.

`--agent-output` returns only the decision and call hash to the
agent: no rule ids, limits, or field paths to probe against.

## Quick start

Build (Rust; the only dependency is `ondo-patch` in the parent directory):

```console
$ cargo build --release
$ cargo build --release --manifest-path ../Cargo.toml
$ export PATH="$PWD/target/release:$PWD/../target/release:$PATH"
```

The shipped example evidence is dated `2026-12-24T11:30:00Z`, so this
walkthrough pins `--now`. Drop every `--now` for real use.

Operator side — approve a rule, pin it in a manifest, and file
evidence after a real callback verification:

```console
$ ondo-patch compile --in ../examples/correction.json --out rule.json \
    --now 2026-12-24T09:00:00Z
$ ondo-patch approve --rule rule.json --approver ops-lead \
    --now 2026-12-24T10:00:00Z
$ ondo-gate manifest --rule rule.json --out manifest.json
$ mkdir -m 700 evidence queue
$ ondo-gate issue --call examples/agent-call.json \
    --evidence examples/evidence.json --evidence-dir evidence \
    --now 2026-12-24T12:00:00Z
```

Agent side — every proposed call goes through the gate:

```console
$ ondo-gate check --rule rule.json --manifest manifest.json \
    --call examples/agent-call.json \
    --evidence-dir evidence --queue-dir queue --log decisions.log \
    --now 2026-12-24T12:00:00Z \
    --allow-tool vendor_payment.update_bank_account \
    --sensitive-tool vendor_payment.update_bank_account \
    -- cat
{
  "decision": "ALLOW",
  ...
}
$ echo $?
0
```

Exit codes: `0` ALLOW and the tool succeeded, `6` dry run that
would allow (not an authorization), `2` REQUIRE (queued), `3` BLOCK, `4` usage
for operator commands, `5` the tool ran and failed. Never run the
tool yourself after a gate decision: only the gate spends evidence,
so only the gate may run the tool.

`ondo-gate hash-call --call call.json` prints the call hash an
evidence record must bind to, for verification systems that file
records themselves. A record is
`{"version": 1, "call_hash": "sha256:…", "evidence": {…}}` in a
`.json` file in the store.

## Deployment boundary — read this

The gate only works if the agent cannot reach around it:

- The agent must not be able to write the evidence store, the rule
  files, the manifest, or the log, and must not be able to run
  `ondo-gate issue` / `manifest` or the tool directly. The store
  directory and records must not be group- or world-writable; the
  gate refuses a store that is.
- `args.source`, vendor identity, and similar trigger fields must
  be populated by your adapter from where the request actually
  arrived, in the exact spelling rules name. The gate strips
  evidence; it cannot know the agent lied about `source` — that is
  what `--sensitive-tool` and honest adapters are for.
- The arguments judged are the arguments forwarded, byte for byte
  in one envelope. If the downstream tool re-reads the destination
  from a database at execution time, that race is yours: pass the
  destination explicitly or use a version precondition.
- Approval queue entries are snapshots for a human who sees the
  exact tool and arguments from the gate, never a summary written
  by the agent. A queue approval satisfies missing evidence only;
  it cannot override a BLOCK, a candidate rule, or an expired rule,
  because issuing evidence does not change those decisions.

## Honest limits

- The tool's stdout and stderr are discarded, and processes it
  leaves in the background are killed about two seconds after it
  exits. A tool that needs to return data must write it elsewhere.
- Tool arguments may not use exponent notation in numbers.
- A record filed straight into the store is not protected by the
  `issue` lock. Two different verifications filed for one call are
  two authorizations.
- `issue` binds whatever `--call` file it is given. Take that file
  from your own review of the queued entry, never from a path the
  agent can still write.
- Spent records in `.used/` are what stops reuse. Do not prune
  them while their evidence could still be fresh.
- Unix is the supported platform. Permission checks and process
  group cleanup do not apply elsewhere. Only the store and queue
  modes are checked, not their owner or parent directories.

- Evidence authenticity is the issuing system's job. The gate
  proves a record was filed in a store the agent cannot write,
  bound to this exact call, and spent once. Whether the callback
  really happened is on the humans and systems filing records.
  Signed evidence records are the next step when evidence is
  produced on another machine; verification belongs here, in the
  gate, so the ONDO core stays dependency-free.
- One call at a time. Split payments under a per-call cap and
  cumulative velocity limits are not tracked here.
- Changing a vendor's callback number is as sensitive as changing
  the bank account. Gate contact changes with their own rule, and
  verify against the number on file before the change.
- Freshness trusts the gate machine's clock. `--now` is an operator
  control for tests and replay; never let the agent supply it.

## Development

```console
$ cargo test
$ cargo clippy --all-targets -- -D warnings
$ cargo fmt --check
```

`tests/cheating_agent.rs` is the point of the project: forged
evidence, lying about source/vendor/change type, unknown tools,
evidence for another account, arguments tampered after issue,
concurrent replay, restamped rules, and log leakage — each
asserting the mock tool's effect count, not just the decision text.

## License

Apache-2.0. See [LICENSE](LICENSE).
