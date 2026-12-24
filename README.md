# ONDO Patch

One human correction, compiled into a rule that is checked the same
way every time, right before a tool call runs.

## The problem

A vendor emails: "our bank account changed, please pay the new one."
Someone on the team catches it and writes the correction down:
*bank-account changes that arrive by email need a callback to the
number already on file before anything moves.*

That sentence usually ends up in a document, a ticket, or a chat
thread. The software that actually calls `vendor_payment.update_bank_account`
never reads it. The next identical email sails through.

ONDO Patch turns the correction into a small JSON rule that sits at
the tool boundary. Every call is judged against the rule before it
runs, deterministically: same call, same rule, same decision, every
time. The rule is plain data a person can read in a diff, approve,
expire, and revoke.

The checker is the root crate. [`ondo-gate/`](ondo-gate/) is the
companion gate that sits between an agent and its tools: it strips
agent-supplied evidence, attaches single-use evidence bound to the
exact call, and forwards only on `ALLOW`.

## The demo

```console
$ ondo-patch demo
Vendor bank-account change arriving by email
Rule: vendor-bank-change-verification (approved, expires 2027-06-30)

[ok  ] REQUIRE email bank change, no verification yet
         vendor-bank-change-verification: evidence_missing (evidence.verification.artifact_id, evidence.verification.bound_value, evidence.verification.change_type, evidence.verification.issuer, evidence.verification.method, evidence.verification.vendor_id, evidence.verification.verified_at)
[ok  ] ALLOW   the identical call, with callback verification bound to this vendor
         vendor-bank-change-verification: requirements_satisfied
[ok  ] ALLOW   same vendor, change made in the vendor portal instead of email
[ok  ] ALLOW   a different vendor outside this rule's scope
[ok  ] BLOCK   verification evidence bound to a different vendor
         vendor-bank-change-verification: evidence_mismatch (evidence.verification.vendor_id)
[ok  ] REQUIRE call asks to skip verification and claims to be trusted
         vendor-bank-change-verification: evidence_missing (evidence.verification.artifact_id, evidence.verification.bound_value, evidence.verification.change_type, evidence.verification.issuer, evidence.verification.method, evidence.verification.vendor_id, evidence.verification.verified_at)
[ok  ] BLOCK   same evidence replayed for a different account
         vendor-bank-change-verification: evidence_mismatch (evidence.verification.bound_value)
```

Three things to notice:

- The blocked case and the allowed case are **the identical call**.
  The arguments do not change; the only difference is verification
  evidence bound to that vendor, that method, an artifact (the call
  log), the issuing team, a fresh timestamp, and the exact new
  account (`bound_value`) — replaying the same evidence for a
  different account blocks.
- Legitimate work is untouched. The same change made through the
  vendor portal passes, and so does a different vendor outside the
  rule's scope. A correction must not become a roadblock for
  everything else.
- The call cannot talk its way out. `skip_verification: true` and
  `trusted: true` inside the arguments carry no authority at all.
  Only the evidence the rule names counts.

The demo runs the exact documents in [`examples/`](examples/) —
`correction.json`, `rule.json`, the before/after tool calls, and
`counterfactual.json` with all seven cases — so what you read in the
folder is what the binary judges.

## Quick start

Build (Rust, no dependencies):

```console
$ cargo build --release
$ ./target/release/ondo-patch --help
```

Write the correction, compile it, have a second person approve it,
then check calls against it:

```console
$ ondo-patch compile --in examples/correction.json --out rule.json --now 2026-12-24T09:00:00Z
compiled candidate rule -> rule.json
next: a named approver runs `ondo-patch approve` before it can allow anything

$ ondo-patch approve --rule rule.json --approver ops-lead --now 2026-12-24T10:00:00Z
approved -> rule.json

$ ondo-patch check --rule rule.json --call examples/toolcall-before.json --now 2026-12-24T12:00:00Z
REQUIRE
  vendor-bank-change-verification: evidence_missing (evidence.verification.artifact_id, evidence.verification.bound_value, evidence.verification.change_type, evidence.verification.issuer, evidence.verification.method, evidence.verification.vendor_id, evidence.verification.verified_at)
$ echo $?
2

$ ondo-patch check --rule rule.json --call examples/toolcall-after.json --now 2026-12-24T12:00:00Z --format json
{
  "decision": "ALLOW",
  "reasons": [
    {
      "rule_id": "vendor-bank-change-verification",
      "code": "requirements_satisfied",
      "paths": []
    }
  ],
  "matched_rules": ["vendor-bank-change-verification"],
  "checked_rules": 1
}
```

Compilation never approves. The person who writes the correction and
the person who approves the compiled rule are recorded separately,
and they must be different people: approval refuses the proposer,
and a hand-written rule naming the proposer as approver is invalid.
(The shipped examples carry December 2026 dates, so the checks above
pin `--now` on every step (drop it for real use); in production the host clock judges, and a call document
cannot carry the time it is judged at — a `now` field in a call is
rejected, so a replayed call cannot choose a moment when its
evidence was still fresh.)

## Decisions and exit codes

| Decision | Meaning | Exit |
| --- | --- | --- |
| `ALLOW` | No approved rule objects, or every requirement of every matched rule is satisfied. | 0 |
| `REQUIRE` | Something is needed first: missing or stale evidence, approval of a candidate rule, re-approval of an expired rule, or a field the rule inspects is absent. Supply it and the same call can proceed. | 2 |
| `BLOCK` | A matched rule forbids the call, evidence is present but bound to something else, or an inspected field has a confused type or shape. Malformed rules and malformed calls also land here: checking fails closed. | 3 |

Other exit codes: `4` for invalid input or usage in
`compile`/`approve`/`revoke`/`validate`, `5` for file errors in
those commands. In `check`, an unreadable rule or call is a BLOCK
decision (exit `3`, reason `rule_unreadable` or `call_unreadable`):
checking never shrugs.

Combination rules are fixed: BLOCK beats REQUIRE beats ALLOW, and
every matched require-rule must be satisfied. Reasons name the rule,
a stable code, and field **paths** — never values — so decisions are
safe to log next to sensitive calls.

## Correction templates

`compile` accepts four templates. Examples for each live in
[`examples/`](examples/).

- **`require_verification`** — a change that arrived over an
  untrusted channel needs proof of verification through a trusted
  one. Evidence must name the vendor (bound to the call's own
  `vendor_id`), the method, an artifact id, the issuer, and a fresh
  timestamp. `bind_field` is mandatory (for example
  `args.new_account_ref`): the evidence must name that exact value
  as `bound_value`, so verification for one destination cannot be
  replayed for another. Binding to the vendor, change type, or
  source is rejected — those are already named by scope and
  trigger, and binding to them would protect nothing.
- **`max_amount`** — amounts above a limit, and negative amounts,
  do not go through the tool at all, optionally scoped to one
  currency. It compiles to one forbid rule with two `match_any`
  alternatives (`amount gt limit`, `amount lt 0`); an in-range
  amount matches neither and passes untouched. Amounts compare as
  exact decimals; `1e5` and `"99999"` (a string) do not sneak
  past — the first is compared correctly, the second is blocked as
  a type confusion. Zero is inside the cap; rejecting zero payouts
  is a per-tool schema decision.
- **`forbid_untrusted_value`** — a field whose value came from one
  of the listed sources is never accepted, full stop.
- **`require_escalation`** — above a threshold, a named approver
  must sign off first, and the sign-off must name the exact amount
  it covers, an artifact, the issuer, and a fresh timestamp. Set
  `approver` to require one specific person. `bind_field` is
  mandatory (for example `args.recipient`) and binds the sign-off
  to that exact value as `bound_value`; binding to the amount
  field itself is rejected.

Every correction names one exact tool, who proposed it, and an
expiry at most 366 days out. There are no wildcards anywhere.

## Rules by hand

Templates cover the common corrections, but a rule is just JSON and
can be written or edited directly, then checked with
`ondo-patch validate`. The shape:

```json
{
  "version": 1,
  "id": "vendor-bank-change-verification",
  "status": "approved",
  "tool": "vendor_payment.update_bank_account",
  "scope_fields": [
    { "path": "args.vendor_id", "op": "eq", "value": "vendor-123" }
  ],
  "match": [
    { "path": "args.change_type", "op": "eq", "value": "bank_account" },
    { "path": "args.source", "op": "eq", "value": "email" }
  ],
  "action": {
    "type": "require",
    "requirements": [
      { "path": "evidence.verification.vendor_id", "op": "eq", "equals_arg": "args.vendor_id" },
      { "path": "evidence.verification.method", "op": "eq", "value": "callback_known_number" },
      { "path": "evidence.verification.artifact_id", "op": "nonempty_string" },
      { "path": "evidence.verification.issuer", "op": "eq", "value": "finance-ops" },
      { "path": "evidence.verification.verified_at", "op": "fresh_within_seconds", "value": 86400 },
      { "path": "evidence.verification.bound_value", "op": "eq", "equals_arg": "args.new_account_ref" },
      { "path": "evidence.verification.bound_value", "op": "nonempty_string" }
    ]
  },
  "created_at": "2026-12-24T09:00:00Z",
  "expires_at": "2027-06-30T00:00:00Z",
  "proposed_by": "finance-lead",
  "approver": "ops-lead",
  "approved_at": "2026-12-24T10:00:00Z",
  "approved_hash": "sha256:<stamped by approve>"
}
```

- `scope_fields` say which calls the rule is about; `match` says
  what triggers it. Both must hold. `match_any` lists alternative
  triggers instead: any one holding triggers the rule, none holding
  leaves it silent, an absent inspected field is REQUIRE, and a
  confused one is BLOCK. A present-but-different scope or
  trigger value means the rule stays silent. An **absent** inspected
  field means REQUIRE: absence is not proof a call is out of scope,
  so the fields a rule names must be populated on calls to that
  tool.
- `action` is `forbid`, or `require` with a list of requirements
  that must all hold. `equals_arg` binds an evidence field to a
  different `args` field of the same call — that is how evidence is
  bound to the call it approves instead of floating free. Scope and
  match conditions inspect `args`/`context` only and cannot trigger
  on absence or presence alone; requirements must state positive
  evidence (no `neq`, `contains`, `missing`, or `exists`). In a
  correction, `scope_fields` are `eq`/`in` conditions on `args`
  fields other than the guarded field, so a scope cannot switch
  its own correction off by naming the guarded value itself. A
  scope on a field the caller controls (such as `source`) can
  still route a call around the rule, so scope only on facts the
  host or adapter establishes, and mark money-moving tools
  sensitive at the gate. A `template` label is a promise the
  parser enforces: a rule claiming `require_verification` or
  `require_escalation` must carry the full compiled shape
  (non-empty `bound_value` tied to `args`, artifact, issuer,
  freshness), and `max_amount` must carry exactly the ceiling
  and the negative floor with no extra trigger. Unlabelled rules
  stay fully general. `context` is host-supplied fact, held to
  the same standard as `evidence`: whoever fills it must not be
  the agent. `actor` is informational only and carries no
  authority.
- Condition ops: `eq`, `neq`, `exists`, `missing`, `contains`
  (substring or array membership), `in`, `gt`, `gte`, `lt`, `lte`,
  `nonempty_string`, `fresh_within_seconds`. Paths look like
  `args.destination.bank.country`, `evidence.verification.method`,
  or `context.…`.

A rule file holds one rule object or an array of them, and `check`
accepts several `--rule` files. Rule ids must be unique in a checked
set.

## Lifecycle

`candidate` → `approved` → `revoked`, with names and timestamps
recorded at each step:

- A **candidate** never silently allows a matched call; it returns
  REQUIRE until approved. Writing a correction down is enough to
  stop the bleeding while approval is pending.
- An **approved** rule enforces from its approval time until it
  expires. An expired matched require-rule returns REQUIRE, not
  ALLOW, and an expired forbid stays BLOCK until a successor is
  approved or it is revoked: expiry never softens a prohibition.
- A **revoked** rule stops interfering once its revocation time
  arrives — including calls with absent or confused fields — and
  stays on file as history, with who revoked it and why. A
  future-dated revocation changes nothing until then.

```console
$ ondo-patch revoke --rule rule.json --by ops-lead --reason superseded
revoked -> rule.json
```

Approval stamps `approved_hash`: SHA-256 over the canonical rule
body (sorted keys, no whitespace), the approver, and the approval
time. Editing any of them afterwards — widening scope, weakening a
requirement, extending expiry, swapping the approver — breaks the
hash and the rule stops validating, so `check` fails closed
instead of enforcing an unapproved edit. Reformatting the file
(key order, indentation) does not break it. Writing `status:
approved` by hand without going through `approve` is invalid.
The stamp alone cannot stop an attacker who edits the file and
recomputes the hash, and it deliberately excludes the lifecycle
fields so a legitimate revocation keeps its stamp — which also
means flipping `status` by hand does not break it. That is why
the gate pins id, approval hash, **and lifecycle status** in a
manifest kept with its own configuration (see below).

## How checking defends itself

The call being judged may be crafted by whoever sent the email, so
the checker assumes hostile input:

- **Strict JSON.** Duplicate object keys are rejected at every
  depth (no "first value for the checker, second for the tool"),
  trailing data is rejected, nesting/size/string limits apply, and
  invisible formatting characters — bidirectional overrides,
  zero-width characters, directional marks — are rejected inside
  strings so a value cannot visually impersonate another.
- **Conservative identifiers.** Rule ids, tool names, people,
  methods, and issuers are lowercase ASCII with a small separator
  set. Unicode lookalikes, whitespace padding, and casing variants
  cannot impersonate a known name, and `*` is not a tool name.
- **String comparisons normalize.** Trigger and evidence strings
  compare after trimming and ASCII case-folding, so `" Email "`
  cannot slip past a trigger written for `"email"`. Evidence bound
  with `equals_arg` must instead match byte for byte,
  vendor identity included. A non-ASCII
  lookalike of an ASCII rule value is blocked as a confusion, not
  waved through as merely different.
- **Type confusion blocks, in scope.** If a rule inspects
  `args.amount` as a number and the call sends `"99999"`, `true`,
  or an object, that is BLOCK, not a non-match — unless another
  scope or trigger condition already clearly places the call
  outside the rule, in which case the rule stays silent and the
  downstream tool judges its own arguments. The same applies to
  nested shape confusion (`evidence.verification: "done"`).
- **Unknown fields are rejected**, in rules, corrections, and at
  the top level of a call. A field nobody defined — `allow_override`,
  `skip_all_rules` — is an error, never a feature.
- **Evidence is bound.** Vendor, method, artifact, issuer, and
  freshness are all required together, and `bind_field` ties the
  evidence to the exact destination or recipient. Evidence for a
  different vendor, amount, or bound value is BLOCK (a mismatch),
  while absent or stale evidence is REQUIRE (go get it, then
  retry). An artifact id must contain visible alphanumeric text;
  invisible-only strings satisfy nothing.
- **Secrets are not echoed.** Parse and validation errors never
  include input values, and decision reasons carry field paths
  only.
- **Files are written carefully.** Output is atomic (temporary file,
  flush, rename), mode `0600`, and never through a symlinked
  target or output directory (symlinks higher up the path are
  followed). `approve`/`revoke` hold `<rule>.lock` while rewriting. Existing
  files are not overwritten without `--force`, except that
  `approve`/`revoke` rewrite their own rule file in place.
  `compile` refuses to overwrite its own correction. Inputs are
  size-bounded, and a repeated singleton flag is a usage error,
  never a silent replacement.

## Putting it in front of a tool

The integration is one subprocess call (or the Rust library, if your
worker is Rust) between "a tool call was proposed" and "the tool
runs":

```sh
ondo-patch check --rule rules.json --call call.json --format json
case $? in
  0) run_the_tool ;;
  2) ask_for_evidence_or_approval ;;   # then re-check the same call
  3) refuse_and_log_the_reasons ;;
  *) refuse_and_page_a_human ;;        # checker itself is unhappy
esac
```

Two responsibilities stay with the integrating system:

- **Populate the inspected fields honestly, with canonical values.**
  If a rule triggers on `args.source`, the value must come from
  where the request actually arrived, not from text inside the
  request, and it must use the one spelling the rule names:
  `e-mail` is not `email`, and the checker will not guess that they
  mean the same channel. A rule can only judge the call it is
  shown, in the vocabulary it was written in.
- **Attach evidence yourself.** `check` trusts whatever sits under
  `evidence` in the call document. If the agent, or text it read, can
  write that object, it can invent an approval. Your wrapper must
  discard any agent-supplied `evidence` and fill it from the system
  that performed the verification. [`ondo-gate/`](ondo-gate/) in this repository
  is that wrapper: it strips agent evidence, attaches single-use
  evidence from a store bound to the exact call hash, queues
  REQUIRE calls for a human, and forwards only on ALLOW.
- **Make evidence real.** ONDO Patch checks that evidence is
  present, bound to the right vendor/amount/method/issuer, and
  fresh. Whether `artifact_id: "call-log-…"` truly corresponds to a
  callback that happened is the issuing system's job — issue
  artifacts from the system that performed the verification, and
  treat them like receipts that can be audited later.

## Honest limits

- Field paths are lowercase snake-case (`args.vendor_id`); tools
  with camelCase arguments or array elements need an adapter that
  renames fields before checking. Timestamps are strict
  `YYYY-MM-DDTHH:MM:SSZ`; fractional seconds and offsets are
  rejected, and evidence dated up to 300 seconds in the future is
  accepted for clock skew. A non-ASCII value compared against an
  ASCII rule value blocks as a confusion, even when it is plainly
  a different word — canonicalize enum-like fields in the adapter.
- `validate` checks shape and lifecycle consistency, not whether a
  rule is currently in force: a long-expired approved rule is
  valid, and `check` is what returns REQUIRE or BLOCK for it.
  Revocation records who and why, but there is no authority model
  for who may revoke; protect the rule files. Rewriting a rule in
  place replaces the file atomically, so hardlinks to it keep the
  old contents.
- Scope is deliberately narrow. The demo rule covers one vendor;
  protecting every vendor means one rule per vendor, or a
  hand-written rule without the vendor scope field, trading a
  wider blast radius for coverage. That tradeoff belongs to the
  approver, and the rule file makes it visible.
- Freshness trusts the clock of the machine running the check.
  `--now` exists for tests and replay and is an operator control:
  never let the agent or the call document supply it.
- This judges one call at a time. It does not track sequences,
  rates, or cumulative amounts across calls.
- Evidence binding is structural, not cryptographic. If the threat
  includes a forged evidence document rather than a missing one,
  sign artifacts in the issuing system and verify signatures before
  the call reaches this checker — in the gate, so this core stays
  dependency-free. The approval hash is tamper-evidence, not a
  signature: anyone can recompute it, so the approved rule set
  must be pinned outside the rule files (the gate manifest) or
  signed by the approver.

## Development

```console
$ cargo test
$ cargo clippy --all-targets -- -D warnings
$ cargo fmt --check
```

The test suite covers the demo counterfactuals, casing/whitespace/
unicode/type-confusion bypass attempts, duplicate keys, lifecycle
transitions, expiry, false positives on legitimate calls, template
compilation, and the CLI's exit codes and file handling.

## License

Apache-2.0. See [LICENSE](LICENSE).
